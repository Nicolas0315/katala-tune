//! Apple's AGX accelerators publish a percentage in PerformanceStatistics.
use super::*;

const IOKIT_SOURCE: &str = "IOKit IOAccelerator Device Utilization %";
const CF_FLOAT64: c_int = 6; // kCFNumberFloat64Type
const MACMON_SOURCE: &str = "macmon gpu_scaled_ratio";

struct IoObject(u32);
impl Drop for IoObject {
    fn drop(&mut self) {
        // SAFETY: each nonzero handle returned by IOKit is owned exactly once.
        unsafe { IOObjectRelease(self.0) };
    }
}

struct CfValue(std::ptr::NonNull<c_void>);
impl CfValue {
    fn new(value: *const c_void) -> Option<Self> {
        std::ptr::NonNull::new(value.cast_mut()).map(Self)
    }
    fn key(key: &CStr) -> Option<Self> {
        // SAFETY: the argument is a NUL-terminated UTF-8 constant.
        Self::new(unsafe { CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), CF_UTF8) })
    }
}
impl Drop for CfValue {
    fn drop(&mut self) {
        // SAFETY: only retained Create-rule objects enter this wrapper.
        unsafe { CFRelease(self.0.as_ptr()) };
    }
}

pub(super) struct Accelerators {
    services: Vec<(u64, IoObject)>,
    statistics: CfValue,
    utilization: CfValue,
}

impl Accelerators {
    pub(super) fn open() -> Option<Self> {
        // AGXAccelerator is the Apple GPU subclass of IOAccelerator. Other drivers
        // have different statistics and must not be attributed to the Apple GPU.
        // SAFETY: the class name is NUL-terminated; the matching call consumes matching.
        let matching = unsafe { IOServiceMatching(c"AGXAccelerator".as_ptr()) };
        let mut iterator = 0;
        if matching.is_null() || unsafe { IOServiceGetMatchingServices(0, matching, &mut iterator) } != 0 || iterator == 0 {
            return None;
        }
        let iterator = IoObject(iterator);
        let mut services = Vec::new();
        loop {
            // SAFETY: iterator remains owned for the duration of enumeration.
            let service = unsafe { IOIteratorNext(iterator.0) };
            if service == 0 {
                break;
            }
            let service = IoObject(service);
            let mut id = 0;
            // SAFETY: service is alive and id is writable. IDs stay local; sorting
            // gives each integrated GPU a consistent slot throughout the session.
            if unsafe { IORegistryEntryGetRegistryEntryID(service.0, &mut id) } != 0 {
                return None;
            }
            services.push((id, service));
        }
        if services.is_empty() || unsafe { IOIteratorIsValid(iterator.0) } == 0 {
            return None;
        }
        services.sort_unstable_by_key(|(id, _)| *id);
        Some(Self { services, statistics: CfValue::key(c"PerformanceStatistics")?, utilization: CfValue::key(c"Device Utilization %")? })
    }

    fn read(&self, service: &IoObject) -> Option<f64> {
        // SAFETY: both service and CFString are retained; the resulting property is owned.
        let stats = CfValue::new(unsafe { IORegistryEntryCreateCFProperty(service.0, self.statistics.0.as_ptr(), std::ptr::null(), 0) })?;
        // SAFETY: verify CF types before accessing the dictionary and borrowed number.
        unsafe {
            if CFGetTypeID(stats.0.as_ptr()) != CFDictionaryGetTypeID() {
                return None;
            }
            let number = CFDictionaryGetValue(stats.0.as_ptr(), self.utilization.0.as_ptr());
            let mut value = 0.0_f64;
            if number.is_null() || CFGetTypeID(number) != CFNumberGetTypeID() || !CFNumberGetValue(number, CF_FLOAT64, (&mut value as *mut f64).cast()) {
                return None;
            }
            valid_percent(value)
        }
    }
}

fn valid_percent(value: f64) -> Option<f64> {
    (0.0..=100.0).contains(&value).then_some(value)
}

pub(super) fn enrich(rows: &mut Vec<Value>, accelerators: Option<&Accelerators>) {
    let Some(row) = rows.first_mut() else { return };
    if row["util"].is_number() {
        row["util_source"] = json!(MACMON_SOURCE);
        return;
    }
    if let Some(accelerators) = accelerators {
        apply_readings(rows, accelerators.services.iter().map(|(_, service)| accelerators.read(service)).collect());
    }
}

fn apply_readings(rows: &mut Vec<Value>, readings: Vec<Option<f64>>) {
    if readings.len() == 1 {
        if let Some(value) = readings[0] {
            let row = &mut rows[0];
            row["util"] = json!(value);
            row["util_source"] = json!(IOKIT_SOURCE);
            if row["source"] != "macmon IOReport" {
                row["source"] = json!(IOKIT_SOURCE);
            }
        }
        return;
    }
    // macmon's aggregate sensor values cannot be attributed to one of several devices.
    let mut aggregate = rows.remove(0);
    for (index, reading) in readings.iter().enumerate() {
        let mut row = json!({"name":format!("Apple GPU {}", index + 1),"source":IOKIT_SOURCE});
        if let Some(value) = reading {
            row["util"] = json!(value);
            row["util_source"] = json!(IOKIT_SOURCE);
        }
        rows.push(row);
    }
    if ["power_w", "temp_c", "clocks_graphics_mhz"].iter().any(|k| aggregate[*k].is_number()) {
        aggregate["name"] = json!("Apple GPU (macmon aggregate)");
        aggregate["aggregate"] = json!(true);
        rows.push(aggregate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_percent_keeps_endpoints_and_rejects_invalid_readings() {
        for n in [0.0, 5.25, 100.0] {
            assert_eq!(valid_percent(n), Some(n));
        }
        for n in [-1.0, 100.5, f64::NAN, f64::INFINITY] {
            assert_eq!(valid_percent(n), None);
        }
    }

    #[test]
    fn device_readings_preserve_zero_unknown_and_independent_macmon_sensors() {
        let aggregate = json!({"name":"Apple GPU","source":"macmon IOReport","temp_c":42,"power_w":3.5});
        let mut rows = vec![aggregate.clone()];
        apply_readings(&mut rows, vec![Some(0.0)]);
        assert_eq!((rows[0]["util"].as_f64(), rows[0]["temp_c"].as_u64(), rows[0]["power_w"].as_f64()), (Some(0.0), Some(42), Some(3.5)));
        let mut rows = vec![aggregate];
        apply_readings(&mut rows, vec![Some(35.5), None, Some(0.0)]);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["util"], 35.5);
        assert!(rows[1]["util"].is_null() && rows[1]["util_source"].is_null());
        assert_eq!(rows[2]["util"], 0.0);
        assert!(rows[0]["power_w"].is_null() && rows[3]["util"].is_null());
        assert_eq!(rows[3]["power_w"], 3.5);
        let mut sample = macmon_metrics(&json!({"gpu_scaled_ratio":0.0,"gpu_power":3.5})).unwrap();
        enrich(sample.get_mut("gpu").unwrap().as_array_mut().unwrap(), None);
        assert_eq!(sample["gpu"][0]["util_source"], MACMON_SOURCE);
        assert_eq!(sample["gpu"][0]["util"], 0.0);
    }
}
