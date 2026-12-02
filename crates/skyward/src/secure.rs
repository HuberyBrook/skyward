//! What the phone's own secure services need before they will run inside a
//! recovery: the libraries their partitions were built against, and a
//! service directory that knows the phone describes them.

use anyhow::{ensure, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Where a phone keeps the bundles of shared libraries its own partitions
/// were built against.
const BUNDLE_DIRS: [&str; 4] = ["/mnt/system_ext/apex", "/mnt/system/system/apex", "/mnt/product/apex", "/vendor/apex"];

/// The file inside a bundle that holds its filesystem. It is stored whole,
/// so the bundle can be opened where it lies.
const BUNDLE_IMAGE: &str = "apex_payload.img";

/// Where Android opens its bundles, and the directory of 64-bit libraries
/// inside one.
const BUNDLE_MOUNT: &str = "/apex";
const BUNDLE_LIBS: &str = "lib64";

/// Which build of the vendor interface the phone's own partitions were
/// made for.
const VENDOR_INTERFACE: &str = "ro.vndk.version";

/// Where the phone describes the services its own partitions carry, and
/// where a recovery looks for such descriptions.
const DESCRIPTIONS: [&str; 2] = ["/vendor/etc/vintf/manifest", "/odm/etc/vintf/manifest"];
const RECOVERY_DESCRIPTIONS: &str = "/system/etc/vintf/manifest";

/// The name init knows the service directory by, and the program it runs.
const DIRECTORY_SERVICE: &str = "servicemanager";
const DIRECTORY_PROGRAM: &str = "/system/bin/servicemanager";

/// Where init says which process each of its services runs as, one
/// property per service, the service's name following this.
const SERVICE_PIDS: &str = "init.svc_debug_pid.";

/// How long a service init starts again may take to register again.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);

/// How long init may take to see a service it stopped gone.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// The loader a program built to run before anything is mounted asks for,
/// and where the installed system keeps the one it was built for: in the
/// bundle that carries the rest of its own runtime.
const EARLY_LOADER: &str = "/system/bin/bootstrap/linker64";
const RUNTIME_BUNDLE: &str = "com.android.runtime";
const BUNDLE_LOADER: &str = "bin/linker64";

/// The loader the installed system's own bootstrap programs are loaded by,
/// which is the same one the runtime bundle carries.
const SYSTEM_LOADER: &str = "/mnt/system/system/bin/bootstrap/linker64";

/// Which programs may register which hardware services, and where the
/// directory for those services looks for that.
const SERVICE_LABELS: &str = "/mnt/system/system/etc/selinux/plat_hwservice_contexts";
const PLATFORM_SERVICE_LABELS: &str = "/mnt/system/system/etc/selinux/plat_service_contexts";
const RECOVERY_LABELS: &str = "/system/etc/selinux";

/// Where Android's dynamic linker reads its namespace configuration, and the
/// recovery ramdisk's stock copy.
const LINKER_CONFIG: &str = "/linkerconfig/ld.config.txt";
const STOCK_LINKER_CONFIG: &str = "/system/etc/ld.config.txt";

/// The driver the phone's hardware services talk over, as they expect to
/// find it and as a recovery has it.
const HARDWARE_DRIVER: &str = "/dev/hwbinder";
const HARDWARE_DRIVER_NODE: &str = "/dev/binderfs/hwbinder";

/// The directory for those services is itself one of them, and it turns
/// itself off when the running system does not describe it.
const HARDWARE_DIRECTORY: &str = "android.hidl.manager@1.2::IServiceManager/default";

/// What says the directory is off. It is read by the services, and in a
/// recovery there is nothing else to set it.
const DIRECTORY_OFF: &str = "hwservicemanager.disabled";

/// Where a recovery is given the descriptions of the services the running
/// system carries. A recovery has no framework of its own, so this is read
/// as the framework's description of what it offers.
const RECOVERY_MANIFEST: &str = "/system/etc/vintf/manifest.xml";

/// Give the installed system's own programs the loader they ask for.
/// A loader and the lowest libraries are built together and agree between
/// them on how a program's own storage is laid out, so the installed
/// system's programs are loaded by the installed system's loader rather
/// than by the older one a recovery carries. The bootstrap service
/// directory asks for it under a name a recovery does not carry.
pub fn prepare_loader() -> Result<()> {
    let loader = Path::new(EARLY_LOADER);
    if loader.is_file() {
        return Ok(());
    }
    // The runtime bundle carries the loader the installed system boots with;
    // where the bundle cannot be opened, the copy the system's own bootstrap
    // programs are loaded by is the same loader.
    let from = match bundle(RUNTIME_BUNDLE)?.map(|at| at.join(BUNDLE_LOADER)).filter(|p| p.is_file()) {
        Some(from) => from,
        None => Path::new(SYSTEM_LOADER).to_path_buf(),
    };
    ensure!(from.is_file(), "no loader at {} for the installed system's programs", from.display());
    let dir = loader.parent().expect("the loader is in a directory");
    fs::create_dir_all(dir).with_context(|| format!("make {}", dir.display()))?;
    // Made under the recovery's own umask the folder is root's alone, and
    // the programs that ask for this loader run as the users their init
    // scripts name: as the system's own folder is, it is open to all.
    fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .with_context(|| format!("open {} to every user", dir.display()))?;
    if loader.exists() {
        fs::remove_file(loader).with_context(|| format!("take away {}", loader.display()))?;
    }
    std::os::unix::fs::symlink(&from, loader).with_context(|| format!("point {} at {}", loader.display(), from.display()))?;
    Ok(())
}

/// What the directory for the phone's hardware services of the older kind
/// needs before it will run inside a recovery. The program is the installed
/// system's own: it is built to run before any partition is mounted, so it
/// asks for a loader under a name a recovery does not carry; it decides what
/// may register from labels a recovery does not carry either; and it reads
/// the driver under a name that a recovery, which has the driver's own
/// filesystem, does not have.
///
/// `wanted` names the hardware services that will be asked for.
pub fn prepare_hardware_directory(wanted: &[String]) -> Result<()> {
    prepare_loader()?;
    let driver = Path::new(HARDWARE_DRIVER);
    if !driver.exists() {
        std::os::unix::fs::symlink(HARDWARE_DRIVER_NODE, driver)
            .with_context(|| format!("point {HARDWARE_DRIVER} at {HARDWARE_DRIVER_NODE}"))?;
    }
    // The system's own init opens the driver to every program, as it does
    // /dev/binder; a recovery's, which uses none of it, leaves it root's
    // alone, and the directory and the services that register with it run
    // as the users their init scripts name.
    fs::set_permissions(driver, std::os::unix::fs::PermissionsExt::from_mode(0o666))
        .with_context(|| format!("open {HARDWARE_DRIVER} to every program"))?;
    let from = Path::new(SERVICE_LABELS);
    let into = Path::new(RECOVERY_LABELS).join(from.file_name().expect("a named file"));
    fs::create_dir_all(RECOVERY_LABELS).with_context(|| format!("make {RECOVERY_LABELS}"))?;
    // The directory reads both of these as the user its init script names,
    // and what the recovery makes under its own umask is root's alone: they
    // are given the modes the system's own copies have.
    fs::set_permissions(RECOVERY_LABELS, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .with_context(|| format!("open {RECOVERY_LABELS} to every user"))?;
    fs::copy(from, &into).with_context(|| format!("copy {} to {}", from.display(), into.display()))?;
    fs::set_permissions(&into, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        .with_context(|| format!("let every user read {}", into.display()))?;
    let manifest_dir = Path::new(RECOVERY_MANIFEST).parent().expect("manifest is in a directory");
    fs::create_dir_all(manifest_dir).with_context(|| format!("make {}", manifest_dir.display()))?;
    fs::set_permissions(manifest_dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .with_context(|| format!("open {} to every user", manifest_dir.display()))?;
    fs::write(RECOVERY_MANIFEST, describe_hardware(wanted)?).with_context(|| format!("write {RECOVERY_MANIFEST}"))?;
    fs::set_permissions(RECOVERY_MANIFEST, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        .with_context(|| format!("let every user read {RECOVERY_MANIFEST}"))?;
    // The directory turns itself off when it cannot find its own
    // description, and a run of it before this was written may have left
    // that behind.
    skyward_sys::set_prop(DIRECTORY_OFF, "false")?;
    Ok(())
}

/// The description a recovery offers of the hardware services that will be
/// asked for, and of the directory they are asked of. Each is named as the
/// package it is in and the rest of its name, which is how a description
/// holds the two.
fn describe_hardware(wanted: &[String]) -> Result<String> {
    let mut out = String::from("<manifest version=\"1.0\" type=\"framework\">\n");
    for name in std::iter::once(HARDWARE_DIRECTORY).chain(wanted.iter().map(String::as_str)) {
        let (package, rest) = name
            .split_once('@')
            .with_context(|| format!("{name} does not read as a hardware service's name"))?;
        out.push_str("    <hal format=\"hidl\">\n");
        out.push_str(&format!("        <name>{package}</name>\n"));
        out.push_str("        <transport>hwbinder</transport>\n");
        out.push_str(&format!("        <fqname>@{rest}</fqname>\n"));
        out.push_str("    </hal>\n");
    }
    out.push_str("</manifest>\n");
    Ok(out)
}

/// Open the bundle of libraries the phone's own partitions were built
/// against and give the directory they are in. A phone whose partitions
/// need no bundle has none to open.
pub fn libraries() -> Result<Option<PathBuf>> {
    let installed = skyward_vab::current_slot()?.map(skyward_info::installed_props).transpose()?;
    let version = installed.as_ref().and_then(|props| props.get(VENDOR_INTERFACE)).cloned()
        .or_else(|| skyward_sys::prop(VENDOR_INTERFACE));
    let Some(version) = version else { return Ok(None) };
    Ok(bundle(&format!("com.android.vndk.v{version}"))?.map(|at| at.join(BUNDLE_LIBS)))
}

/// Open the bundle of this name where it lies, and give where it is. A
/// bundle the phone does not carry gives nothing; one already open is left
/// as it is.
fn bundle(name: &str) -> Result<Option<PathBuf>> {
    let at = Path::new(BUNDLE_MOUNT).join(name);
    if skyward_block::mount::is_mount_point(&at)? {
        return Ok(Some(at));
    }
    let Some(file) = BUNDLE_DIRS.iter().map(|d| Path::new(d).join(format!("{name}.apex"))).find(|p| p.is_file()) else {
        return Ok(None);
    };
    let (offset, length) = image(&file)?;
    let device = skyward_block::loopdev::attach(&file, offset, length)?;
    fs::create_dir_all(&at).with_context(|| format!("make {}", at.display()))?;
    skyward_block::mount::mount_ro(&device, &at)?;
    Ok(Some(at))
}

/// Where the filesystem lies inside a bundle.
fn image(file: &Path) -> Result<(u64, u64)> {
    let f = fs::File::open(file).with_context(|| format!("open {}", file.display()))?;
    let mut bundle = zip::ZipArchive::new(f).with_context(|| format!("read what is in {}", file.display()))?;
    let entry = bundle.by_name(BUNDLE_IMAGE).with_context(|| format!("{} holds no {BUNDLE_IMAGE}", file.display()))?;
    if entry.compression() != zip::CompressionMethod::Stored {
        anyhow::bail!("{} keeps its {BUNDLE_IMAGE} packed, which cannot be opened where it lies", file.display());
    }
    let start = entry.data_start().with_context(|| format!("{BUNDLE_IMAGE} in {} says where it is not", file.display()))?;
    Ok((start, entry.size()))
}

/// Configure Android's dynamic linker namespaces so vendor programs launched
/// via the installed system's loader resolve VNDK libraries cleanly without
/// colliding with the newer system's C++/OpenSSL/libbinder ABI, while keeping
/// the recovery ramdisk's own `[recovery]` namespace intact for `/system/bin`.
pub fn prepare_linker_config(vndk_libs: Option<&Path>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let base = fs::read_to_string(LINKER_CONFIG)
        .or_else(|_| fs::read_to_string(STOCK_LINKER_CONFIG))
        .unwrap_or_default();
    let mut recovery_dirs = Vec::new();
    let mut recovery_body = Vec::new();
    let mut section: Option<&str> = None;
    for line in base.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = Some(name);
            continue;
        }
        match section {
            None => {
                if let Some(rest) = trimmed.strip_prefix("dir.recovery") {
                    let dir = rest.trim_start().strip_prefix('=').map(str::trim).unwrap_or("");
                    if !matches!(dir, "/vendor/bin" | "/odm/bin" | "") {
                        recovery_dirs.push(format!("dir.recovery = {dir}"));
                    }
                }
            }
            Some("recovery") => recovery_body.push(line.to_string()),
            Some(_) => {}
        }
    }
    if recovery_dirs.is_empty() {
        recovery_dirs.push("dir.recovery = /system/bin".to_string());
        recovery_dirs.push("dir.recovery = /system_root/system/bin".to_string());
    }
    if recovery_body.is_empty() {
        recovery_body.push("namespace.default.isolated = false".to_string());
        recovery_body.push("namespace.default.search.paths = /system/${LIB}:/vendor/${LIB}".to_string());
    }

    let vndk_apex = vndk_libs.and_then(Path::parent);
    let mut vendor_search = String::from("/odm/${LIB}:/odm/${LIB}/hw:/odm/${LIB}/egl:/vendor/${LIB}:/vendor/${LIB}/hw:/vendor/${LIB}/egl");
    let mut vendor_permitted = String::from("/odm:/vendor:/system/vendor");
    if let Some(apex) = vndk_apex {
        let apex = apex.display();
        vendor_search.push_str(&format!(":{apex}/${{LIB}}"));
        vendor_permitted.push_str(&format!(":{apex}"));
    }

    let mut out = String::new();
    for dir in &recovery_dirs {
        out.push_str(dir);
        out.push('\n');
    }
    out.push_str("dir.vendor = /vendor/bin\n");
    out.push_str("dir.vendor = /odm/bin\n");
    out.push_str("dir.installed = /mnt/system/system/bin\n");
    out.push_str("dir.installed = /mnt/system_ext/bin\n\n");
    out.push_str("[recovery]\n");
    for line in &recovery_body {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("\n[vendor]\n");
    out.push_str("additional.namespaces = system\n");
    out.push_str("namespace.default.isolated = true\n");
    out.push_str("namespace.default.visible = true\n");
    out.push_str(&format!("namespace.default.search.paths = {vendor_search}\n"));
    out.push_str(&format!("namespace.default.permitted.paths = {vendor_permitted}\n"));
    out.push_str("namespace.default.links = system\n");
    out.push_str("namespace.default.link.system.shared_libs = libc.so:libm.so:libdl.so:libdl_android.so:liblog.so:libz.so:libbinder_ndk.so:libnativewindow.so:libsync.so:libvndksupport.so:libcgrouprc.so:libneuralnetworks_packageinfo.so:libEGL.so:libGLESv1_CM.so:libGLESv2.so:libGLESv3.so:libvulkan.so:libandroid_net.so:libclang_rt.ubsan_standalone-aarch64-android.so\n\n");
    out.push_str("namespace.system.isolated = true\n");
    out.push_str("namespace.system.search.paths = /mnt/system/system/${LIB}/bootstrap:/mnt/system/system/${LIB}:/mnt/system_ext/${LIB}:/apex/com.android.runtime/${LIB}/bionic\n");
    out.push_str("namespace.system.permitted.paths = /mnt/system:/mnt/system_ext:/apex/com.android.runtime\n\n");
    out.push_str("[installed]\n");
    out.push_str("namespace.default.isolated = false\n");
    out.push_str("namespace.default.search.paths = /mnt/system/system/${LIB}/bootstrap:/mnt/system/system/${LIB}:/mnt/system_ext/${LIB}:/apex/com.android.runtime/${LIB}/bionic\n");

    let config = Path::new(LINKER_CONFIG);
    let dir = config.parent().expect("linker config is in a directory");
    fs::create_dir_all(dir).with_context(|| format!("make {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("open {} to every user", dir.display()))?;
    fs::write(config, out).with_context(|| format!("write {LINKER_CONFIG}"))?;
    fs::set_permissions(config, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("let every user read {LINKER_CONFIG}"))?;
    Ok(())
}

/// Give the phone's service directory the descriptions of the services in
/// `wanted`, and the description files in `files`, which the phone keeps
/// apart from the rest. The directory turns away a hardware service the
/// running system does not describe, and a recovery starts up describing
/// only the few services of its own. Only the descriptions that are needed
/// are taken: the directory reads the whole of its description directory
/// at once, and one file it cannot make sense of leaves it describing
/// nothing.
pub fn publish_descriptions(wanted: &[String], files: &[String]) -> Result<usize> {
    let labels = Path::new(PLATFORM_SERVICE_LABELS);
    let labels_into = Path::new(RECOVERY_LABELS).join(labels.file_name().expect("a named file"));
    if labels.is_file() && !labels_into.exists() {
        fs::create_dir_all(RECOVERY_LABELS).with_context(|| format!("make {RECOVERY_LABELS}"))?;
        fs::set_permissions(RECOVERY_LABELS, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .with_context(|| format!("open {RECOVERY_LABELS} to every user"))?;
        fs::copy(labels, &labels_into).with_context(|| format!("copy {} to {}", labels.display(), labels_into.display()))?;
        fs::set_permissions(&labels_into, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .with_context(|| format!("let every user read {}", labels_into.display()))?;
    }
    let into = Path::new(RECOVERY_DESCRIPTIONS);
    fs::create_dir_all(into).with_context(|| format!("make {}", into.display()))?;
    if let Some(parent) = into.parent() {
        fs::set_permissions(parent, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .with_context(|| format!("open {} to every user", parent.display()))?;
    }
    // Both directories read these as the users their init scripts name,
    // and what the recovery makes under its own umask is root's alone: the
    // folder and each description are given the modes the system's own
    // copies have.
    fs::set_permissions(into, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .with_context(|| format!("open {} to every user", into.display()))?;
    let mut copied = 0;
    let mut take = |from: &Path, text: &str| -> Result<()> {
        let name = from.file_name().with_context(|| format!("{} names no file", from.display()))?;
        let to = into.join(name);
        fs::write(&to, as_framework(text)).with_context(|| format!("copy {}", from.display()))?;
        fs::set_permissions(&to, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .with_context(|| format!("let every user read {}", to.display()))?;
        copied += 1;
        Ok(())
    };
    for dir in DESCRIPTIONS {
        let listing = match fs::read_dir(dir) {
            Ok(listing) => listing,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {dir}")),
        };
        for entry in listing {
            let from = entry.with_context(|| format!("read {dir}"))?.path();
            if from.extension().is_none_or(|e| e != "xml") {
                continue;
            }
            let text = fs::read_to_string(&from).with_context(|| format!("read {}", from.display()))?;
            if wanted.iter().any(|w| describes(&text, w)) {
                take(&from, &text)?;
            }
        }
    }
    for file in files {
        let from = Path::new(file);
        take(from, &fs::read_to_string(from).with_context(|| format!("read {file}"))?)?;
    }
    let rewritten = say_framework(into)?;
    if copied > 0 || rewritten > 0 {
        // The directory reads the descriptions once and keeps to them, so
        // it has to start again to see these. It comes back knowing nothing
        // of what had registered with it, and nothing registers again by
        // itself, so init starts each of those services again, as the
        // installed system's init does whenever its directory restarts.
        //
        // A directory not yet running needs none of that: it reads what is
        // there when it starts, and a recovery's init runs no directory of
        // its own to be restarted through.
        if let Some(was) = crate::services::running(DIRECTORY_PROGRAM) {
            let registered = registered()?;
            skyward_sys::set_prop("ctl.restart", DIRECTORY_SERVICE).context("have the service directory start again")?;
            answering_again(Some(was))?;
            register_again(&registered)?;
        }
    }
    Ok(copied)
}

/// What has registered with the service directory, each with the init
/// service whose process serves it; the directory's own entry is left out.
fn registered() -> Result<Vec<(String, String)>> {
    let Some(directory) = crate::services::running(DIRECTORY_PROGRAM) else { return Ok(Vec::new()) };
    let binder = skyward_binder::driver::Binder::open()?;
    let started = skyward_sys::props(SERVICE_PIDS);
    let mut out = Vec::new();
    for name in skyward_binder::service::names(&binder)? {
        let Some(service) = skyward_binder::service::find(&binder, &name)? else { continue };
        let pid = skyward_binder::service::pid(&service).with_context(|| format!("ask which process serves {name}"))?;
        if pid == directory {
            continue;
        }
        let (prop, _) = started
            .iter()
            .find(|(_, value)| value.parse() == Ok(pid))
            .with_context(|| format!("{name} is served by process {pid}, which init does not run, so nothing would register it again"))?;
        out.push((name, prop[SERVICE_PIDS.len()..].to_string()));
    }
    Ok(out)
}

/// Have init start again the services behind what had registered, and wait
/// until each name is registered once more. A restart through init waits
/// out the pause it keeps between two starts of a service, seconds after
/// the service last started; stopping it and starting it does not.
fn register_again(registered: &[(String, String)]) -> Result<()> {
    let services: BTreeSet<&str> = registered.iter().map(|(_, service)| service.as_str()).collect();
    for service in &services {
        skyward_sys::set_prop("ctl.stop", service).with_context(|| format!("have init stop {service}"))?;
    }
    for service in &services {
        skyward_sys::wait_prop(&format!("init.svc.{service}"), "stopped", STOP_TIMEOUT)?;
        skyward_sys::set_prop("ctl.start", service).with_context(|| format!("have init start {service} again"))?;
    }
    let binder = skyward_binder::driver::Binder::open()?;
    let until = Instant::now() + REGISTER_TIMEOUT;
    for (name, service) in registered {
        while skyward_binder::service::find(&binder, name)?.is_none() {
            ensure!(Instant::now() < until, "{name} has not registered again since init started {service} again");
            std::thread::sleep(Duration::from_millis(50));
        }
        skyward_sys::kmsg(&format!("{name} registered again from {service}"))?;
    }
    Ok(())
}

/// A description of what the running system offers, rather than of what
/// the phone's own partitions carry. A recovery publishes a description
/// into the place both readers take as the framework's, and the newer of
/// the two readers drops the whole set over one description that says it
/// is the phone's.
fn as_framework(text: &str) -> String {
    text.replace("type=\"device\"", "type=\"framework\"").replace("type='device'", "type='framework'")
}

/// Say the same of the descriptions already there, which a recovery ships
/// with, and give how many had to be rewritten.
fn say_framework(dir: &Path) -> Result<usize> {
    let mut rewritten = 0;
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry.with_context(|| format!("read {}", dir.display()))?.path();
        if path.extension().is_none_or(|e| e != "xml") {
            continue;
        }
        let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let said = as_framework(&text);
        if said != text {
            fs::write(&path, said).with_context(|| format!("rewrite {}", path.display()))?;
            rewritten += 1;
        }
    }
    Ok(rewritten)
}

/// Whether a description is of the service registered under `name`, which
/// reads as the interface and then the instance: the description names the
/// two separately.
fn describes(text: &str, name: &str) -> bool {
    let Some((interface, instance)) = name.rsplit_once('/') else { return false };
    let Some((package, interface)) = interface.rsplit_once('.') else { return false };
    text.contains(package) && text.contains(&format!("{interface}/{instance}"))
}

/// Wait until the service directory is a new process and takes calls
/// again. init is only asked to restart it, so for a moment the one that
/// has not read the new descriptions is still the one answering.
fn answering_again(was: Option<u32>) -> Result<()> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let now = crate::services::running(DIRECTORY_PROGRAM);
        // Looking the directory up in itself answers nothing, and that it
        // answers at all is the whole question.
        if now.is_some() && now != was && crate::services::reachable() {
            return Ok(());
        }
        if std::time::Instant::now() >= until {
            anyhow::bail!("the service directory did not come back");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
