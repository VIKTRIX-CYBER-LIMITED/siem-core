//! Bounded, zero-dependency, explicit-allowlist XML parser for Windows Scheduled Tasks
//! (`C:\Windows\System32\Tasks\*`) and IIS `applicationHost.config` / site `web.config`.
//!
//! Security invariants:
//! - Pure safe Rust (`forbid(unsafe_code)` outside Windows syscall modules), zero XXE/DTD.
//! - Ignores comments (`<!-- ... -->`), processing instructions (`<?...?>`), and DTDs.
//! - Hard secret blocklist + explicit element/attribute allowlist: NEVER descends into or
//!   reads `<machineKey>`, `<connectionStrings>`, `<appSettings>`, `<identity>`,
//!   `<credentials>`, `<membership>`, `<sessionState>`, or `password` attributes.

use crate::posture_types::{
    IisAppPoolEntry, IisSiteEntry, IIS_KIND_ISAPI_FILTER, IIS_KIND_MANAGED_HANDLER,
    IIS_KIND_MANAGED_MODULE, IIS_KIND_NATIVE_HANDLER, IIS_KIND_NATIVE_MODULE,
    IIS_KIND_NATIVE_MODULE_REF,
};

const MAX_XML_DEPTH: usize = 32;
const MAX_XML_EVENTS: usize = 32_768;

const SECRET_XML_SECTIONS: &[&str] = &[
    "connectionstrings",
    "appsettings",
    "machinekey",
    "identity",
    "credentials",
    "membership",
    "sessionstate",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedTaskXml {
    pub command: String,
    pub arguments: String,
    pub working_dir: String,
    pub user_id: String,
    pub run_level: String,
    pub com_clsid: String,
    pub com_data: String,
    pub enabled: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIisModule {
    pub scope: String,
    pub kind: String,
    pub name: String,
    pub path_or_type: String,
    pub site_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedIisConfig {
    pub modules: Vec<ParsedIisModule>,
    pub app_pools: Vec<IisAppPoolEntry>,
    pub sites: Vec<IisSiteEntry>,
    pub truncated: bool,
}

fn decode_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        if semi > 12 {
            out.push('&');
            rest = after;
            continue;
        }
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                if let Ok(cp) = u32::from_str_radix(&ent[2..], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
            _ if ent.starts_with('#') => {
                if let Ok(cp) = ent[1..].parse::<u32>() {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
            _ => {
                out.push('&');
                out.push_str(ent);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn strip_ns_prefix(tag: &str) -> &str {
    tag.rsplit(':').next().unwrap_or(tag)
}

fn parse_tag_attrs(raw_attrs: &str) -> (Vec<(String, String)>, bool) {
    let mut attrs = Vec::new();
    let mut truncated = false;
    let bytes = raw_attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' {
            break;
        }
        if attrs.len() >= 32 {
            truncated = true;
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let name = raw_attrs[name_start..i].trim();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            truncated = true;
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            truncated = true;
        }
        let val = decode_xml_entities(&raw_attrs[val_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        if !name.is_empty() {
            attrs.push((name.to_ascii_lowercase(), val));
        }
    }
    (attrs, truncated)
}

fn attr_val<'a>(attrs: &'a [(String, String)], key: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

enum XmlToken<'a> {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
    },
    End {
        name: String,
    },
    Text(&'a str),
}

fn tokenize_xml(xml: &str) -> (Vec<XmlToken<'_>>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut cursor = xml;
    while !cursor.is_empty() {
        if out.len() >= MAX_XML_EVENTS {
            if !cursor.trim().is_empty() {
                truncated = true;
            }
            break;
        }
        let Some(lt) = cursor.find('<') else {
            let txt = cursor.trim();
            if !txt.is_empty() {
                out.push(XmlToken::Text(txt));
            }
            break;
        };
        if lt > 0 {
            let txt = cursor[..lt].trim();
            if !txt.is_empty() {
                out.push(XmlToken::Text(txt));
            }
        }
        let rest = &cursor[lt..];
        if let Some(after) = rest.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                truncated = true;
                break;
            };
            cursor = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let Some(end) = after.find("]]>") else {
                truncated = true;
                break;
            };
            let cdata = &after[..end];
            if !cdata.is_empty() {
                out.push(XmlToken::Text(cdata));
            }
            cursor = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                truncated = true;
                break;
            };
            cursor = &after[end + 2..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<!") {
            let Some(end) = after.find('>') else {
                truncated = true;
                break;
            };
            cursor = &after[end + 1..];
            continue;
        }
        // Scan to closing '>' respecting quoted attribute strings.
        let bytes = rest.as_bytes();
        let mut q: Option<u8> = None;
        let mut gt_pos = None;
        for (idx, &b) in bytes.iter().enumerate().skip(1) {
            if let Some(qb) = q {
                if b == qb {
                    q = None;
                }
            } else if b == b'"' || b == b'\'' {
                q = Some(b);
            } else if b == b'>' {
                gt_pos = Some(idx);
                break;
            }
        }
        let Some(gt) = gt_pos else {
            truncated = true;
            break;
        };
        let inside = rest[1..gt].trim();
        cursor = &rest[gt + 1..];
        if inside.is_empty() {
            continue;
        }
        if let Some(close_name) = inside.strip_prefix('/') {
            let name = strip_ns_prefix(close_name.trim()).to_ascii_lowercase();
            out.push(XmlToken::End { name });
            continue;
        }
        let self_closing = inside.ends_with('/');
        let body = if self_closing {
            inside[..inside.len() - 1].trim()
        } else {
            inside
        };
        let split_at = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let name = strip_ns_prefix(&body[..split_at]).to_ascii_lowercase();
        let attrs = if split_at < body.len() {
            let (parsed_attrs, attr_trunc) = parse_tag_attrs(&body[split_at..]);
            if attr_trunc {
                truncated = true;
            }
            parsed_attrs
        } else {
            Vec::new()
        };
        out.push(XmlToken::Start {
            name,
            attrs,
            self_closing,
        });
    }
    (out, truncated)
}

/// Strictly parse Windows Scheduled Task XML into structured action + principal fields.
pub fn parse_scheduled_task_xml(xml: &str) -> Option<ParsedTaskXml> {
    let (tokens, tok_trunc) = tokenize_xml(xml);
    let mut out = ParsedTaskXml {
        enabled: true,
        truncated: tok_trunc,
        ..Default::default()
    };
    let mut stack: Vec<String> = Vec::new();
    for tok in tokens {
        match tok {
            XmlToken::Start {
                name, self_closing, ..
            } => {
                if !self_closing {
                    if stack.len() < MAX_XML_DEPTH {
                        stack.push(name);
                    } else {
                        out.truncated = true;
                    }
                }
            }
            XmlToken::End { name } => {
                if let Some(pos) = stack.iter().rposition(|s| s == &name) {
                    stack.truncate(pos);
                }
            }
            XmlToken::Text(raw_txt) => {
                let Some(leaf) = stack.last().map(String::as_str) else {
                    continue;
                };
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i))
                    .map(String::as_str)
                    .unwrap_or("");
                let txt = decode_xml_entities(raw_txt);
                match (parent, leaf) {
                    ("exec", "command") if out.command.is_empty() => out.command = txt,
                    ("exec", "arguments") if out.arguments.is_empty() => out.arguments = txt,
                    ("exec", "workingdirectory") if out.working_dir.is_empty() => {
                        out.working_dir = txt
                    }
                    ("comhandler", "classid") if out.com_clsid.is_empty() => out.com_clsid = txt,
                    ("comhandler", "data") if out.com_data.is_empty() => out.com_data = txt,
                    ("principal", "userid") if out.user_id.is_empty() => out.user_id = txt,
                    ("principal", "runlevel") if out.run_level.is_empty() => out.run_level = txt,
                    ("settings", "enabled") => {
                        out.enabled = !txt.eq_ignore_ascii_case("false");
                    }
                    _ => {}
                }
            }
        }
    }
    if out.command.is_empty() && out.com_clsid.is_empty() && !out.truncated {
        None
    } else {
        Some(out)
    }
}

fn is_secret_path(stack: &[String]) -> bool {
    stack
        .iter()
        .any(|tag| SECRET_XML_SECTIONS.contains(&tag.as_str()))
}

fn extract_iis_add_module(
    parent: &str,
    attrs: &[(String, String)],
    scope: &str,
    site_name: &str,
) -> Option<ParsedIisModule> {
    let name = attr_val(attrs, "name").trim();
    match parent {
        "globalmodules" => {
            let image = attr_val(attrs, "image").trim();
            if name.is_empty() && image.is_empty() {
                return None;
            }
            Some(ParsedIisModule {
                scope: scope.to_string(),
                kind: IIS_KIND_NATIVE_MODULE.to_string(),
                name: name.to_string(),
                path_or_type: image.to_string(),
                site_name: site_name.to_string(),
            })
        }
        "isapifilters" => {
            let path = attr_val(attrs, "path").trim();
            if name.is_empty() && path.is_empty() {
                return None;
            }
            Some(ParsedIisModule {
                scope: scope.to_string(),
                kind: IIS_KIND_ISAPI_FILTER.to_string(),
                name: name.to_string(),
                path_or_type: path.to_string(),
                site_name: site_name.to_string(),
            })
        }
        "modules" => {
            let mtype = attr_val(attrs, "type").trim();
            if name.is_empty() && mtype.is_empty() {
                return None;
            }
            // Managed module has a `type` attribute; native module references a globalModule by name.
            let kind = if mtype.is_empty() {
                IIS_KIND_NATIVE_MODULE_REF
            } else {
                IIS_KIND_MANAGED_MODULE
            };
            Some(ParsedIisModule {
                scope: scope.to_string(),
                kind: kind.to_string(),
                name: name.to_string(),
                path_or_type: mtype.to_string(),
                site_name: site_name.to_string(),
            })
        }
        "handlers" => {
            let script_proc = attr_val(attrs, "scriptprocessor").trim();
            let htype = attr_val(attrs, "type").trim();
            let target = if !script_proc.is_empty() {
                script_proc
            } else {
                htype
            };
            if target.is_empty() {
                return None;
            }
            Some(ParsedIisModule {
                scope: scope.to_string(),
                kind: if !script_proc.is_empty() {
                    IIS_KIND_NATIVE_HANDLER
                } else {
                    IIS_KIND_MANAGED_HANDLER
                }
                .to_string(),
                name: name.to_string(),
                path_or_type: target.to_string(),
                site_name: site_name.to_string(),
            })
        }
        _ => None,
    }
}

/// Strictly parse IIS `applicationHost.config` via an explicit element + attribute allowlist.
/// Hard security invariant: NEVER reads or emits `<machineKey>`, `<connectionStrings>`,
/// `<appSettings>`, `<identity>`, `<credentials>`, or `password` attributes.
pub fn parse_iis_application_host_xml(xml: &str, max_sites: usize) -> ParsedIisConfig {
    const MAX_MODS: usize = 128;
    const MAX_POOLS: usize = 64;
    let site_cap = max_sites.clamp(1, 32);

    let (tokens, tok_trunc) = tokenize_xml(xml);
    let mut cfg = ParsedIisConfig {
        truncated: tok_trunc,
        ..Default::default()
    };
    let mut stack: Vec<String> = Vec::new();
    let mut cur_pool: Option<IisAppPoolEntry> = None;
    let mut cur_site: Option<IisSiteEntry> = None;

    for tok in tokens {
        match tok {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
            } => {
                let parent = stack.last().map(String::as_str).unwrap_or("");
                if !is_secret_path(&stack) && !SECRET_XML_SECTIONS.contains(&name.as_str()) {
                    if name == "add"
                        && matches!(parent, "globalmodules" | "isapifilters" | "modules" | "handlers")
                    {
                        if let Some(m) = extract_iis_add_module(parent, &attrs, "applicationHost", "") {
                            if cfg.modules.len() < MAX_MODS {
                                cfg.modules.push(m);
                            } else {
                                cfg.truncated = true;
                            }
                        }
                    } else if name == "add" && parent == "applicationpools" {
                        let pname = attr_val(&attrs, "name").trim();
                        if !pname.is_empty() {
                            let entry = IisAppPoolEntry {
                                name: pname.to_string(),
                                runtime_version: attr_val(&attrs, "managedruntimeversion")
                                    .trim()
                                    .to_string(),
                                identity_type: String::new(),
                                user_name: String::new(),
                            };
                            if self_closing {
                                if cfg.app_pools.len() < MAX_POOLS {
                                    cfg.app_pools.push(entry);
                                } else {
                                    cfg.truncated = true;
                                }
                            } else {
                                cur_pool = Some(entry);
                            }
                        }
                    } else if name == "processmodel" {
                        if let Some(pool) = cur_pool.as_mut() {
                            // Explicit allowlist: identityType and userName ONLY, NEVER password.
                            pool.identity_type =
                                attr_val(&attrs, "identitytype").trim().to_string();
                            pool.user_name = attr_val(&attrs, "username").trim().to_string();
                        }
                    } else if name == "site" && parent == "sites" {
                        let sname = attr_val(&attrs, "name").trim();
                        if !sname.is_empty() && !self_closing {
                            cur_site = Some(IisSiteEntry {
                                name: sname.to_string(),
                                id: attr_val(&attrs, "id").trim().to_string(),
                                physical_path: String::new(),
                                bindings: Vec::new(),
                            });
                        }
                    } else if name == "binding" && parent == "bindings" {
                        if let Some(site) = cur_site.as_mut() {
                            let proto = attr_val(&attrs, "protocol").trim();
                            let info = attr_val(&attrs, "bindinginformation").trim();
                            if !info.is_empty() {
                                if site.bindings.len() < 16 {
                                    site.bindings.push(format!("{proto}:{info}"));
                                } else {
                                    cfg.truncated = true;
                                }
                            }
                        }
                    } else if name == "virtualdirectory" {
                        if let Some(site) = cur_site.as_mut() {
                            let vpath = attr_val(&attrs, "path").trim();
                            let ppath = attr_val(&attrs, "physicalpath").trim();
                            if !ppath.is_empty()
                                && (vpath == "/" || site.physical_path.is_empty())
                            {
                                site.physical_path = ppath.to_string();
                            }
                        }
                    }
                }
                if !self_closing {
                    if stack.len() < MAX_XML_DEPTH {
                        stack.push(name);
                    } else {
                        cfg.truncated = true;
                    }
                }
            }
            XmlToken::End { name } => {
                if name == "add" {
                    if let Some(pool) = cur_pool.take() {
                        if cfg.app_pools.len() < MAX_POOLS {
                            cfg.app_pools.push(pool);
                        } else {
                            cfg.truncated = true;
                        }
                    }
                } else if name == "site" {
                    if let Some(site) = cur_site.take() {
                        if cfg.sites.len() < site_cap {
                            cfg.sites.push(site);
                        } else {
                            cfg.truncated = true;
                        }
                    }
                }
                if let Some(pos) = stack.iter().rposition(|s| s == &name) {
                    stack.truncate(pos);
                }
            }
            XmlToken::Text(_) => {}
        }
    }
    if cur_pool.is_some() || cur_site.is_some() {
        cfg.truncated = true;
    }
    cfg
}

/// Strictly parse a site's `web.config` for `<modules>` and `<handlers>` ONLY.
/// Explicitly ignores `<connectionStrings>`, `<appSettings>`, `<machineKey>`, etc.
/// Returns `(modules, truncated)` so any cap/depth/event limit is never silent.
pub fn parse_iis_site_web_config_xml(xml: &str, site_name: &str) -> (Vec<ParsedIisModule>, bool) {
    let (tokens, mut truncated) = tokenize_xml(xml);
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    for tok in tokens {
        match tok {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
            } => {
                let parent = stack.last().map(String::as_str).unwrap_or("");
                if !is_secret_path(&stack)
                    && !SECRET_XML_SECTIONS.contains(&name.as_str())
                    && name == "add"
                    && matches!(parent, "modules" | "handlers")
                {
                    if let Some(m) = extract_iis_add_module(parent, &attrs, "web.config", site_name)
                    {
                        if out.len() < 64 {
                            out.push(m);
                        } else {
                            truncated = true;
                        }
                    }
                }
                if !self_closing {
                    if stack.len() < MAX_XML_DEPTH {
                        stack.push(name);
                    } else {
                        truncated = true;
                    }
                }
            }
            XmlToken::End { name } => {
                if let Some(pos) = stack.iter().rposition(|s| s == &name) {
                    stack.truncate(pos);
                }
            }
            XmlToken::Text(_) => {}
        }
    }
    (out, truncated)
}

#[cfg(test)]
mod xml_allowlist_tests {
    use super::*;
    use crate::posture_types::IIS_ALL_MODULE_KINDS;

    #[test]
    fn parses_iis_application_host_and_web_config_with_zero_secret_leakage() {
        let app_host = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <connectionStrings>
    <add name="ProdDb" connectionString="Server=db;User=sa;Password=SUPER_SECRET_DB_PASS" />
  </connectionStrings>
  <appSettings>
    <add key="StripeSecret" value="sk_live_SUPER_SECRET_APPSETTING" />
  </appSettings>
  <system.web>
    <machineKey decryptionKey="SUPER_SECRET_DECRYPT_KEY" validationKey="SUPER_SECRET_VAL_KEY" />
  </system.web>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CORP\svc_iis" password="SUPER_SECRET_POOL_PASSWORD" />
      </add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/">
          <virtualDirectory path="/" physicalPath="C:\inetpub\wwwroot" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:app.example.local" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <globalModules>
      <!-- <add name="CommentedTrap" image="C:\Windows\fake_comment.dll" /> -->
      <add name="StaticFileModule" image="%windir%\System32\inetsrv\static.dll" />
      <add
        name='EvilNativeMod'
        image='C:\vindex-ar-lab\tmp\evil_mod.dll' />
      <add name="UncTrap" image="\\192.0.2.1\share\evil_unc.dll" />
    </globalModules>
    <isapiFilters>
      <add name="CustomFilter" path="C:\inetpub\filters\filt.dll" />
    </isapiFilters>
    <modules>
      <add name="NemesManaged" type="Evil.BackdoorModule, EvilAssembly" />
    </modules>
  </system.webServer>
</configuration>"#;

        let parsed = parse_iis_application_host_xml(app_host, 16);
        let dump = format!("{parsed:?}");
        assert!(!dump.contains("SUPER_SECRET"), "secret leaked: {dump}");
        assert!(!dump.contains("CommentedTrap"), "commented module leaked");
        assert_eq!(parsed.app_pools.len(), 1);
        assert_eq!(parsed.app_pools[0].user_name, r"CORP\svc_iis");
        assert_eq!(parsed.sites.len(), 1);
        assert_eq!(parsed.sites[0].physical_path, r"C:\inetpub\wwwroot");
        assert_eq!(parsed.sites[0].bindings.len(), 2);
        assert!(parsed.modules.iter().all(|m| IIS_ALL_MODULE_KINDS.contains(&m.kind.as_str())));
        assert!(parsed.modules.iter().any(|m| m.name == "EvilNativeMod" && m.kind == IIS_KIND_NATIVE_MODULE));
        assert!(parsed.modules.iter().any(|m| m.name == "UncTrap" && m.path_or_type.starts_with(r"\\192.0.2.1")));
        assert!(parsed.modules.iter().any(|m| m.name == "NemesManaged" && m.kind == IIS_KIND_MANAGED_MODULE));
        assert!(parsed.modules.iter().any(|m| m.name == "CustomFilter" && m.kind == IIS_KIND_ISAPI_FILTER));

        let web_cfg = r#"<configuration>
  <connectionStrings><add name="s" connectionString="Password=WEB_CFG_SECRET"/></connectionStrings>
  <system.web><machineKey decryptionKey="WEB_MKEY_SECRET" /></system.web>
  <system.webServer>
    <modules><add name="SiteBackdoor" type="Site.Implant, SiteDll" /></modules>
    <handlers><add name="ShellHandler" path="*.ashx" verb="*" type="Site.ShellHandler" /></handlers>
  </system.webServer>
</configuration>"#;
        let (site_mods, web_trunc) = parse_iis_site_web_config_xml(web_cfg, "Default Web Site");
        let sdump = format!("{site_mods:?}");
        assert!(!sdump.contains("SECRET"), "web.config secret leaked: {sdump}");
        assert!(!web_trunc);
        assert_eq!(site_mods.len(), 2);
        assert_eq!(site_mods[0].name, "SiteBackdoor");
        assert_eq!(site_mods[1].kind, "managed_handler");

        // Malformed / truncated XML never panics and marks truncated=true.
        let malformed =
            parse_iis_application_host_xml("<configuration><globalModules><add name=\"broken", 4);
        assert!(malformed.truncated);
    }

    #[test]
    fn n5_xml_allowlist_caps_set_truncated_never_silent() {
        // 1. Attribute cap (>32 attrs on a tag) sets truncated=true.
        let mut many_attrs = String::from("<configuration><system.webServer><globalModules><add ");
        for i in 0..33 {
            many_attrs.push_str(&format!("a{i}=\"v{i}\" "));
        }
        many_attrs.push_str("name=\"LateAttr\" image=\"C:\\evil.dll\" /></globalModules></system.webServer></configuration>");
        let parsed_attr = parse_iis_application_host_xml(&many_attrs, 4);
        assert!(parsed_attr.truncated, "attr cap (>32) must set truncated");

        // 2. Site bindings cap (>16 bindings) sets truncated=true.
        let mut many_bindings = String::from(
            "<configuration><system.applicationHost><sites><site name=\"S\" id=\"1\"><bindings>",
        );
        for i in 0..17 {
            many_bindings.push_str(&format!(
                "<binding protocol=\"http\" bindingInformation=\"*:{}:s{i}\" />",
                8000 + i
            ));
        }
        many_bindings.push_str("</bindings></site></sites></system.applicationHost></configuration>");
        let parsed_bind = parse_iis_application_host_xml(&many_bindings, 4);
        assert_eq!(parsed_bind.sites[0].bindings.len(), 16);
        assert!(parsed_bind.truncated, "site bindings cap (>16) must set truncated");

        // 3. web.config module cap (>64 modules) sets truncated=true.
        let mut many_web = String::from("<configuration><system.webServer><modules>");
        for i in 0..65 {
            many_web.push_str(&format!("<add name=\"M{i}\" type=\"Ns.M{i}\" />"));
        }
        many_web.push_str("</modules></system.webServer></configuration>");
        let (mods, web_trunc) = parse_iis_site_web_config_xml(&many_web, "Default");
        assert_eq!(mods.len(), 64);
        assert!(web_trunc, "web.config >64 modules must set truncated");

        // 4. MAX_XML_EVENTS (>32_768 tokens) sets truncated=true.
        let mut huge = String::from("<configuration>");
        for _ in 0..(MAX_XML_EVENTS + 5) {
            huge.push_str("<x/>");
        }
        huge.push_str("</configuration>");
        let parsed_huge = parse_iis_application_host_xml(&huge, 4);
        assert!(parsed_huge.truncated, "MAX_XML_EVENTS overflow must set truncated");

        // 5. MAX_XML_DEPTH (>32 nested tags) sets truncated=true on task XML too.
        let mut deep = String::new();
        for i in 0..35 {
            deep.push_str(&format!("<n{i}>"));
        }
        deep.push_str("<Exec><Command>C:\\deep.exe</Command></Exec>");
        for i in (0..35).rev() {
            deep.push_str(&format!("</n{i}>"));
        }
        let parsed_deep = parse_scheduled_task_xml(&deep).expect("truncated task xml must surface");
        assert!(parsed_deep.truncated, "MAX_XML_DEPTH overflow must set truncated");
    }

    #[test]
    fn parses_scheduled_task_xml_exec_and_com_handler() {
        let task_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec>
    <Command>C:\vindex-ar-lab\tmp\dummy.exe</Command>
    <Arguments>--password TopSecret123 &amp; --run</Arguments>
    <WorkingDirectory>C:\vindex-ar-lab\tmp</WorkingDirectory>
  </Exec></Actions>
</Task>"#;
        let parsed = parse_scheduled_task_xml(task_xml).unwrap();
        assert_eq!(parsed.command, r"C:\vindex-ar-lab\tmp\dummy.exe");
        assert_eq!(parsed.arguments, "--password TopSecret123 & --run");
        assert_eq!(parsed.user_id, "S-1-5-18");
        assert_eq!(parsed.run_level, "HighestAvailable");
        assert!(!parsed.enabled);
    }
}
