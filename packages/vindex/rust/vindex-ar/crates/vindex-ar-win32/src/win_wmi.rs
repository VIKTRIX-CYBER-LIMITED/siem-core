//! Isolated read-only WMI `ROOT\subscription` COM collector (`IWbemLocator` /
//! `IWbemServices` / `IEnumWbemClassObject` / `IWbemClassObject`) using already-locked
//! `windows-sys 0.59.0` (`Win32_System_Com`, `Win32_System_Variant`, `Win32_System_Wmi`).
//!
//! Vtable layouts verified directly against official Windows SDK `WbemCli.h`:
//! - `IWbemLocatorVtbl`: IUnknown (0..2), ConnectServer (3)
//! - `IWbemServicesVtbl`: IUnknown (0..2), ..., ExecQuery (20)
//! - `IEnumWbemClassObjectVtbl`: IUnknown (0..2), Reset (3), Next (4)
//! - `IWbemClassObjectVtbl`: IUnknown (0..2), GetQualifierSet (3), Get (4)

use crate::posture_types::WmiSubscriptionEntry;
use crate::util::to_wide;
use core::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::{
    SysAllocString, SysFreeString, SysStringLen, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::Win32::System::Variant::{VariantClear, VariantInit, VARIANT, VT_BSTR};
use windows_sys::Win32::System::Wmi::{
    WbemLocator as CLSID_WBEM_LOCATOR, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};

const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);
const WMI_NEXT_TIMEOUT_MS: i32 = 2_000;

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IWbemLocatorVtbl {
    base: IUnknownVtbl,
    connect_server: unsafe extern "system" fn(
        this: *mut c_void,
        network_resource: BSTR,
        user: BSTR,
        password: BSTR,
        locale: BSTR,
        security_flags: i32,
        authority: BSTR,
        ctx: *mut c_void,
        namespace: *mut *mut c_void,
    ) -> HRESULT,
}

#[repr(C)]
struct IWbemServicesVtbl {
    base: IUnknownVtbl,
    _slots_3_to_19: [*const c_void; 17],
    exec_query: unsafe extern "system" fn(
        this: *mut c_void,
        query_language: BSTR,
        query: BSTR,
        flags: i32,
        ctx: *mut c_void,
        enumerator: *mut *mut c_void,
    ) -> HRESULT,
}

#[repr(C)]
struct IEnumWbemClassObjectVtbl {
    base: IUnknownVtbl,
    _reset: *const c_void,
    next: unsafe extern "system" fn(
        this: *mut c_void,
        timeout: i32,
        count: u32,
        objects: *mut *mut c_void,
        returned: *mut u32,
    ) -> HRESULT,
}

#[repr(C)]
struct IWbemClassObjectVtbl {
    base: IUnknownVtbl,
    _get_qualifier_set: *const c_void,
    get: unsafe extern "system" fn(
        this: *mut c_void,
        name: PCWSTR,
        flags: i32,
        val: *mut VARIANT,
        cim_type: *mut i32,
        flavor: *mut i32,
    ) -> HRESULT,
}

struct ComInitGuard {
    should_uninit: bool,
}

impl Drop for ComInitGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

struct OwnedComPtr(*mut c_void);

impl Drop for OwnedComPtr {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vtbl = *(self.0 as *const *const IUnknownVtbl);
                if !vtbl.is_null() {
                    ((*vtbl).release)(self.0);
                }
            }
        }
    }
}

struct OwnedBstr(BSTR);

impl OwnedBstr {
    #[allow(unsafe_code)]
    fn new(s: &str) -> Option<Self> {
        let wide = to_wide(s);
        let ptr = unsafe { SysAllocString(wide.as_ptr()) };
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }
}

impl Drop for OwnedBstr {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { SysFreeString(self.0) };
        }
    }
}

#[allow(unsafe_code)]
fn get_bstr_prop(obj: *mut c_void, prop: &str, truncated: &mut bool) -> String {
    const MAX_WMI_BSTR_UNITS: usize = 4096;
    if obj.is_null() {
        return String::new();
    }
    let wprop = to_wide(prop);
    unsafe {
        let mut var: VARIANT = zeroed();
        VariantInit(&mut var);
        let vtbl = *(obj as *const *const IWbemClassObjectVtbl);
        let hr = ((*vtbl).get)(obj, wprop.as_ptr(), 0, &mut var, null_mut(), null_mut());
        let mut out = String::new();
        if hr < 0 {
            *truncated = true;
        } else if var.Anonymous.Anonymous.vt == VT_BSTR {
            let bstr = var.Anonymous.Anonymous.Anonymous.bstrVal;
            if !bstr.is_null() {
                let len = SysStringLen(bstr) as usize;
                if len > 0 {
                    let take = len.min(MAX_WMI_BSTR_UNITS);
                    if len > MAX_WMI_BSTR_UNITS {
                        *truncated = true;
                    }
                    let slice = std::slice::from_raw_parts(bstr, take);
                    out = String::from_utf16_lossy(slice);
                }
            }
        }
        let _ = VariantClear(&mut var);
        out
    }
}

#[allow(unsafe_code)]
fn query_wmi_class(
    svc: *mut c_void,
    wql: &str,
    max_remaining: usize,
    truncated: &mut bool,
    mut on_object: impl FnMut(*mut c_void, &mut bool),
) -> Result<(), &'static str> {
    if max_remaining == 0 {
        *truncated = true;
        return Ok(());
    }
    let lang = OwnedBstr::new("WQL").ok_or("wmi_bstr_alloc_failed")?;
    let query = OwnedBstr::new(wql).ok_or("wmi_bstr_alloc_failed")?;
    let mut enum_raw: *mut c_void = null_mut();
    let hr = unsafe {
        let vtbl = *(svc as *const *const IWbemServicesVtbl);
        ((*vtbl).exec_query)(
            svc,
            lang.0,
            query.0,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            null_mut(),
            &mut enum_raw,
        )
    };
    if hr < 0 || enum_raw.is_null() {
        return Err("wmi_query_failed");
    }
    let enumerator = OwnedComPtr(enum_raw);
    let mut seen = 0usize;
    loop {
        let mut obj_raw: *mut c_void = null_mut();
        let mut returned: u32 = 0;
        let next_hr = unsafe {
            let vtbl = *(enumerator.0 as *const *const IEnumWbemClassObjectVtbl);
            ((*vtbl).next)(enumerator.0, WMI_NEXT_TIMEOUT_MS, 1, &mut obj_raw, &mut returned)
        };
        if next_hr == S_FALSE || returned == 0 || obj_raw.is_null() {
            break;
        }
        if next_hr < 0 {
            return Err("wmi_enum_failed");
        }
        let obj = OwnedComPtr(obj_raw);
        if seen >= max_remaining {
            *truncated = true;
            break;
        }
        seen += 1;
        on_object(obj.0, truncated);
    }
    Ok(())
}

/// Enumerate permanent WMI event subscriptions in `ROOT\subscription` (read-only, capped).
#[allow(unsafe_code)]
pub fn collect_wmi_subscriptions(
    max_entries: usize,
) -> Result<(Vec<WmiSubscriptionEntry>, bool), &'static str> {
    let init_hr = unsafe { CoInitializeEx(null(), COINIT_MULTITHREADED as u32) };
    let should_uninit = if init_hr == S_OK || init_hr == S_FALSE {
        true
    } else if init_hr == RPC_E_CHANGED_MODE {
        false
    } else {
        return Err("wmi_com_init_failed");
    };
    let _com_guard = ComInitGuard { should_uninit };

    let mut loc_raw: *mut c_void = null_mut();
    let hr_loc = unsafe {
        CoCreateInstance(
            &CLSID_WBEM_LOCATOR,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IWBEM_LOCATOR,
            &mut loc_raw,
        )
    };
    if hr_loc < 0 || loc_raw.is_null() {
        return Err("wmi_locator_failed");
    }
    let locator = OwnedComPtr(loc_raw);

    let ns = OwnedBstr::new(r"ROOT\subscription").ok_or("wmi_bstr_alloc_failed")?;
    let mut svc_raw: *mut c_void = null_mut();
    let hr_conn = unsafe {
        let vtbl = *(locator.0 as *const *const IWbemLocatorVtbl);
        ((*vtbl).connect_server)(
            locator.0,
            ns.0,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut svc_raw,
        )
    };
    if hr_conn < 0 || svc_raw.is_null() {
        return Err("wmi_connect_failed");
    }
    let svc = OwnedComPtr(svc_raw);

    let _ = unsafe {
        CoSetProxyBlanket(
            svc.0,
            RPC_C_AUTHN_WINNT,
            0,
            null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            null(),
            0,
        )
    };

    let mut out = Vec::new();
    let mut truncated = false;

    query_wmi_class(
        svc.0,
        "SELECT Name, Query, EventNamespace FROM __EventFilter",
        max_entries.saturating_sub(out.len()),
        &mut truncated,
        |obj, trunc| {
            out.push(WmiSubscriptionEntry {
                kind: "event_filter".to_string(),
                name: get_bstr_prop(obj, "Name", trunc),
                query: get_bstr_prop(obj, "Query", trunc),
                namespace: get_bstr_prop(obj, "EventNamespace", trunc),
                ..Default::default()
            });
        },
    )?;

    query_wmi_class(
        svc.0,
        "SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer",
        max_entries.saturating_sub(out.len()),
        &mut truncated,
        |obj, trunc| {
            out.push(WmiSubscriptionEntry {
                kind: "command_line_consumer".to_string(),
                name: get_bstr_prop(obj, "Name", trunc),
                command_line: get_bstr_prop(obj, "CommandLineTemplate", trunc),
                executable_path: get_bstr_prop(obj, "ExecutablePath", trunc),
                ..Default::default()
            });
        },
    )?;

    query_wmi_class(
        svc.0,
        "SELECT Name, ScriptingEngine, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer",
        max_entries.saturating_sub(out.len()),
        &mut truncated,
        |obj, trunc| {
            out.push(WmiSubscriptionEntry {
                kind: "active_script_consumer".to_string(),
                name: get_bstr_prop(obj, "Name", trunc),
                scripting_engine: get_bstr_prop(obj, "ScriptingEngine", trunc),
                script_filename: get_bstr_prop(obj, "ScriptFileName", trunc),
                command_line: get_bstr_prop(obj, "ScriptText", trunc),
                ..Default::default()
            });
        },
    )?;

    query_wmi_class(
        svc.0,
        "SELECT Filter, Consumer FROM __FilterToConsumerBinding",
        max_entries.saturating_sub(out.len()),
        &mut truncated,
        |obj, trunc| {
            out.push(WmiSubscriptionEntry {
                kind: "filter_to_consumer_binding".to_string(),
                filter_ref: get_bstr_prop(obj, "Filter", trunc),
                consumer_ref: get_bstr_prop(obj, "Consumer", trunc),
                ..Default::default()
            });
        },
    )?;

    Ok((out, truncated))
}
