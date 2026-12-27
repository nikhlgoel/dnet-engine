// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — the licence texts of everything built into what is shipped (T114: "every dependency licence text").
//!
//! MIT, BSD and Apache code may be passed on only with its copyright and licence notices. They are read from what is
//! already on disk, for exactly the versions that are built in; nothing is downloaded:
//!
//! | What                | Which packages                                    | Their texts              |
//! |---------------------|---------------------------------------------------|--------------------------|
//! | Service, CLI, window| `cargo metadata --offline`, normal dependencies   | the cargo registry       |
//! | The window's page   | `package.json` dependencies and the Svelte runtime| `node_modules`           |
//! | The two cores       | `go version -m`, from the built program itself    | the Go module cache      |
//! | Rust and Go runtimes| the toolchains that built them                    | the toolchain's own file |
//!
//! A package with no licence text **fails the build**. The few that ship none are listed by name in
//! [`RUST_WITHOUT_TEXT`] and [`NPM_WITHOUT_TEXT`], with what is shipped in its place; a listed one that no longer needs
//! it fails too, so the list cannot go stale.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::fetch_vendor::{capture, GO_SOURCES};

/// The platform the installer is for: dependencies used only elsewhere are not in it.
const PLATFORM: &str = "x86_64-pc-windows-msvc";
/// The platform of the published phone package.
const ANDROID_PLATFORM: &str = "aarch64-linux-android";

/// The Java and Kotlin libraries in the phone app's package, all Apache-2.0. A test holds this to `build.gradle.kts`.
const ANDROID_LIBRARIES: &[(&str, &str)] = &[
    (
        "androidx.core:core-ktx",
        "https://developer.android.com/jetpack/androidx",
    ),
    (
        "androidx.activity:activity-ktx",
        "https://developer.android.com/jetpack/androidx",
    ),
    (
        "androidx.webkit:webkit",
        "https://developer.android.com/jetpack/androidx",
    ),
    (
        "com.journeyapps:zxing-android-embedded",
        "https://github.com/journeyapps/zxing-android-embedded",
    ),
    ("com.google.zxing:core", "https://github.com/zxing/zxing"),
    (
        "org.jetbrains.kotlin:kotlin-stdlib",
        "https://github.com/JetBrains/kotlin",
    ),
];

/// One thing that is built into a shipped program.
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) version: String,
    /// The licence the package declares, where it declares one.
    pub(crate) licence: String,
    /// Where its source is.
    pub(crate) source: String,
    pub(crate) dir: PathBuf,
    /// A licence file its manifest names, whatever it is called.
    pub(crate) named_file: Option<String>,
    pub(crate) authors: Vec<String>,
}

/// What is shipped for a package that carries no licence file.
#[derive(Clone, Copy)]
pub(crate) enum Instead {
    /// It declares MIT: the MIT terms, with the authors it states. No copyright line is made up.
    Mit,
    /// The identical licence text shipped by this other package.
    TextOf(&'static str),
}

pub(crate) type Exceptions = &'static [(&'static str, Instead)];

pub(crate) const RUST_WITHOUT_TEXT: Exceptions = &[
    // Mozilla Public License 2.0 text, which has no per-project lines; from the same family of projects.
    ("selectors", Instead::TextOf("cssparser")),
    // The same repository as `alloc-no-stdlib`, which carries the repository's BSD licence.
    ("alloc-stdlib", Instead::TextOf("alloc-no-stdlib")),
    ("webview2-com", Instead::Mit),
    ("webview2-com-sys", Instead::Mit),
    ("webview2-com-macros", Instead::Mit),
];

/// The same for the phone app, whose crates are others. A list of its own, so that neither list can name what its
/// program does not carry.
const ANDROID_RUST_WITHOUT_TEXT: Exceptions = &[
    ("alloc-stdlib", Instead::TextOf("alloc-no-stdlib")),
    // The same repositories as the crates whose text is used.
    ("asn1-rs-impl", Instead::TextOf("asn1-rs")),
    ("jni-sys-macros", Instead::TextOf("jni-sys")),
    // Apache-2.0 only; `jni-sys` ships that text (beside its MIT one).
    ("flatbuffers", Instead::TextOf("jni-sys")),
    ("seahash", Instead::Mit),
];

pub(crate) const NPM_WITHOUT_TEXT: Exceptions = &[
    ("is-reference", Instead::Mit),
    ("locate-character", Instead::Mit),
    // The QR code on the invitation screen. Its sources carry the copyright line; the package ships no licence file.
    ("qrcode-generator", Instead::Mit),
];

const MIT_TERMS: &str = "\
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.";

// ------------------------------------------------------------------ finding the texts

fn is_licence_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let code = ["rs", "go", "js", "mjs", "cjs", "ts", "py", "c", "h"];
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| code.contains(&e.to_ascii_lowercase().as_str()))
    {
        return false;
    }
    [
        "license",
        "licence",
        "copying",
        "notice",
        "unlicense",
        "copyright",
        "patents",
    ]
    .iter()
    .any(|start| lower.starts_with(start))
}

/// Folders whose contents are not built into a program.
const NOT_BUILT: &[&str] = &[
    "testdata",
    "tests",
    "test",
    "examples",
    "_examples",
    "benches",
    "node_modules",
    "target",
    ".git",
];

/// The licence files of a package: `(at its top, further in)`, each `(path within the package, text)`. A `LICENSES`
/// folder and the file the manifest names count as the top. Further in are those of code the package carries with it.
type Texts = Vec<(String, String)>;

fn licence_texts(dir: &Path, named_file: Option<&str>) -> Result<(Texts, Texts)> {
    let mut top = BTreeMap::new();
    let mut nested = BTreeMap::new();
    let mut stack = vec![(dir.to_path_buf(), false)];
    while let Some((folder, in_licences)) = stack.pop() {
        let entries = std::fs::read_dir(&folder)
            .with_context(|| format!("{} could not be read", folder.display()))?;
        for entry in entries {
            let path = entry?.path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if path.is_dir() {
                if !NOT_BUILT.contains(&name.as_str()) {
                    let licences = folder == dir && name.eq_ignore_ascii_case("licenses");
                    stack.push((path, in_licences || licences));
                }
                continue;
            }
            if !(in_licences || is_licence_name(&path)) {
                continue;
            }
            let relative = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let text = read_text(&path)?;
            if folder == dir || in_licences {
                top.insert(relative, text);
            } else {
                nested.insert(relative, text);
            }
        }
    }
    if let Some(named) = named_file {
        let relative = named.replace('\\', "/");
        let text = read_text(&dir.join(&relative))?;
        nested.remove(&relative);
        top.insert(relative, text);
    }
    Ok((top.into_iter().collect(), nested.into_iter().collect()))
}

/// The file as text with plain line ends, so the same licence from two packages is one text.
fn read_text(path: &Path) -> Result<String> {
    let bytes =
        std::fs::read(path).with_context(|| format!("{} could not be read", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes)
        .replace("\r\n", "\n")
        .trim_start_matches('\u{feff}')
        .trim_end()
        .to_string())
}

// ------------------------------------------------------------------ one notices file

/// The notices for `packages`: who they are, then each distinct text once with the packages it covers. `used` collects
/// the exceptions that were needed.
pub(crate) fn render(
    title: &str,
    packages: &[Package],
    exceptions: Exceptions,
    used: &mut BTreeSet<&'static str>,
) -> Result<String> {
    if packages.is_empty() {
        bail!("{title}: no package was found, so nothing was checked");
    }
    let mut list = String::new();
    // text -> (the file name it has, the packages it covers)
    let mut texts: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    let mut missing = Vec::new();
    for package in packages {
        let label = format!("{} {}", package.name, package.version);
        let (mut top, nested) = licence_texts(&package.dir, package.named_file.as_deref())
            .with_context(|| format!("the licence texts of {label}"))?;
        let exception = exceptions.iter().find(|(name, _)| *name == package.name);
        let mut note = String::new();
        match (top.is_empty(), exception) {
            (false, None) => {}
            (false, Some(_)) => {
                bail!("{label} now ships a licence file: remove it from the list of exceptions")
            }
            (true, None) => {
                missing.push(format!("{label} ({})", package.licence));
                continue;
            }
            (true, Some(&(name, instead))) => {
                used.insert(name);
                match instead {
                    Instead::Mit => {
                        let authors = if package.authors.is_empty() {
                            "none stated".to_string()
                        } else {
                            package.authors.join(", ")
                        };
                        note = format!(
                            "\n      Ships no licence file. The MIT terms below apply. Authors, as it states them: {authors}"
                        );
                        top.push(("MIT terms".to_string(), MIT_TERMS.to_string()));
                    }
                    Instead::TextOf(other) => {
                        for donor in packages.iter().filter(|p| p.name == other) {
                            top = licence_texts(&donor.dir, donor.named_file.as_deref())?.0;
                            if !top.is_empty() {
                                break;
                            }
                        }
                        if top.is_empty() {
                            bail!(
                                "{label} takes its licence text from {other}, which has none here"
                            );
                        }
                        note = format!(
                            "\n      Ships no licence file. The same licence's text, as {other} ships it, applies."
                        );
                    }
                }
            }
        }
        list.push_str(&format!(
            "  {label}  ({})  {}{note}\n",
            package.licence, package.source
        ));
        for (file, text) in top.into_iter().chain(nested) {
            texts
                .entry(text)
                .or_insert_with(|| (file, BTreeSet::new()))
                .1
                .insert(label.clone());
        }
    }
    if !missing.is_empty() {
        bail!(
            "{title}: no licence text for {}. Find the text, or list the package in crates/xtask/src/notices.rs with what is shipped instead",
            missing.join(", ")
        );
    }

    let mut blocks: Vec<(Vec<String>, String, String)> = texts
        .into_iter()
        .map(|(text, (file, covers))| (covers.into_iter().collect(), file, text))
        .collect();
    blocks.sort();
    let mut out = format!(
        "{title}\n\nThe packages:\n\n{list}\nTheir copyright and licence notices follow, each text once.\n"
    );
    for (covers, file, text) in blocks {
        out.push_str(&format!(
            "\n{}\nApplies to: {}\nFile: {file}\n{}\n\n{text}\n",
            "=".repeat(80),
            covers.join(", "),
            "-".repeat(80),
        ));
    }
    Ok(out)
}

fn check_all_used(used: &BTreeSet<&'static str>, lists: &[Exceptions]) -> Result<()> {
    let unused: Vec<&str> = lists
        .iter()
        .flat_map(|list| list.iter())
        .map(|(name, _)| *name)
        .filter(|name| !used.contains(name))
        .collect();
    if !unused.is_empty() {
        bail!(
            "listed as shipping no licence file but not built in any more: {}",
            unused.join(", ")
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ Rust

/// The third-party crates built into `roots`, from `cargo metadata` output: normal dependencies only, followed through
/// our own crates. Build and development dependencies are not part of the program.
pub(crate) fn rust_packages(metadata: &str, roots: &[&str]) -> Result<Vec<Package>> {
    let value: serde_json::Value = serde_json::from_str(metadata).context("cargo metadata")?;
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let listed = value["packages"].as_array().context("no packages")?;
    let by_id: BTreeMap<String, &serde_json::Value> =
        listed.iter().map(|p| (text(&p["id"]), p)).collect();
    let nodes: BTreeMap<String, &serde_json::Value> = value["resolve"]["nodes"]
        .as_array()
        .context("no dependency graph")?
        .iter()
        .map(|n| (text(&n["id"]), n))
        .collect();

    let mut stack = Vec::new();
    for root in roots {
        let package = listed
            .iter()
            .find(|p| p["name"] == *root && p["source"].is_null())
            .with_context(|| format!("no crate called {root} in the workspace"))?;
        stack.push(text(&package["id"]));
    }
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let node = nodes
            .get(&id)
            .with_context(|| format!("{id} is not resolved"))?;
        for dependency in node["deps"].as_array().into_iter().flatten() {
            let normal = dependency["dep_kinds"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|k| k["kind"].is_null()));
            if normal {
                stack.push(text(&dependency["pkg"]));
            }
        }
    }

    let mut packages = Vec::new();
    for id in seen {
        let package = by_id
            .get(&id)
            .with_context(|| format!("{id} is not listed"))?;
        // Our own crates have no registry source.
        if package["source"].is_null() {
            continue;
        }
        let manifest = PathBuf::from(text(&package["manifest_path"]));
        let (name, version) = (text(&package["name"]), text(&package["version"]));
        packages.push(Package {
            source: format!("https://crates.io/crates/{name}/{version}"),
            licence: text(&package["license"]),
            dir: manifest.parent().context("a manifest path")?.to_path_buf(),
            named_file: package["license_file"].as_str().map(str::to_owned),
            authors: package["authors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(text)
                .collect(),
            name,
            version,
        });
    }
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(packages)
}

fn cargo_metadata(repo_root: &Path, manifest: &str, platform: &str) -> Result<String> {
    let output = Command::new(std::env::var("CARGO").unwrap_or("cargo".into()))
        .current_dir(repo_root)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .args(["--filter-platform", platform, "--manifest-path", manifest])
        .output()
        .context("cargo could not be run")?;
    if !output.status.success() {
        bail!(
            "cargo metadata for {manifest} failed; its crates must already be downloaded (`cargo fetch --manifest-path {manifest}`, or build it once): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?)
}

// ------------------------------------------------------------------ JavaScript

/// Where Node would find `name` from `from`.
pub(crate) fn resolve(from: &Path, name: &str) -> Option<PathBuf> {
    from.ancestors()
        .map(|folder| folder.join("node_modules").join(name))
        .find(|candidate| candidate.join("package.json").is_file())
        .and_then(|found| std::fs::canonicalize(found).ok())
}

fn package_json(dir: &Path) -> Result<serde_json::Value> {
    let path = dir.join("package.json");
    serde_json::from_str(&read_text(&path)?).with_context(|| path.display().to_string())
}

/// The packages the page is built from: what `package.json` lists to run, plus `also` (the Svelte compiler puts its
/// runtime in the page though it is listed as a development dependency), and everything those need. More than ends up
/// in the page is listed rather than less.
pub(crate) fn npm_packages(app: &Path, also: &[&str]) -> Result<Vec<Package>> {
    let app = std::fs::canonicalize(app).with_context(|| app.display().to_string())?;
    let names = |json: &serde_json::Value| -> Vec<String> {
        json["dependencies"]
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    };
    let mut stack: Vec<(PathBuf, String)> = names(&package_json(&app)?)
        .into_iter()
        .chain(also.iter().map(|name| name.to_string()))
        .map(|name| (app.clone(), name))
        .collect();
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    while let Some((from, name)) = stack.pop() {
        let dir = resolve(&from, &name)
            .with_context(|| format!("{name} is not installed (run `pnpm install`)"))?;
        if !seen.insert(dir.clone()) {
            continue;
        }
        let json = package_json(&dir)?;
        stack.extend(names(&json).into_iter().map(|n| (dir.clone(), n)));
        let version = json["version"].as_str().unwrap_or_default().to_string();
        let author = json["author"]
            .as_str()
            .or_else(|| json["author"]["name"].as_str());
        packages.push(Package {
            source: format!("https://www.npmjs.com/package/{name}/v/{version}"),
            licence: json["license"].as_str().unwrap_or("not stated").to_string(),
            named_file: None,
            authors: author.map(str::to_owned).into_iter().collect(),
            name,
            version,
            dir,
        });
    }
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(packages)
}

// ------------------------------------------------------------------ Go

/// The modules built into a Go program, from `go version -m`. A module replaced by a folder (our patched copy) is
/// still that module at that version; one replaced by another module is the other.
pub(crate) fn go_modules(version_output: &str) -> Vec<(String, String)> {
    let mut modules: Vec<(String, String)> = Vec::new();
    for line in version_output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["", "dep", module, version, ..] => {
                modules.push((module.to_string(), version.to_string()));
            }
            ["", "=>", module, version, ..] => {
                let folder = module.starts_with('.') || Path::new(module).is_absolute();
                if let (false, Some(last)) = (folder, modules.last_mut()) {
                    *last = (module.to_string(), version.to_string());
                }
            }
            _ => {}
        }
    }
    modules
}

/// Where the module cache keeps a module: capital letters are written `!` and the small letter.
fn module_dir(cache: &Path, module: &str, version: &str) -> PathBuf {
    let escape = |text: &str| {
        text.chars()
            .flat_map(|c| {
                if c.is_ascii_uppercase() {
                    vec!['!', c.to_ascii_lowercase()]
                } else {
                    vec![c]
                }
            })
            .collect::<String>()
    };
    cache.join(format!("{}@{}", escape(module), escape(version)))
}

fn go_env(name: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(capture("go", &["env", name], None)?.trim()))
}

/// The modules built into any of `programs`, as packages, and the versions of Go that built them.
fn go_packages(programs: &[PathBuf]) -> Result<(Vec<Package>, String)> {
    let cache = go_env("GOMODCACHE")?;
    let mut modules = BTreeSet::new();
    let mut toolchains = BTreeSet::new();
    for program in programs {
        let path = program.to_str().context("a path")?;
        let out = capture("go", &["version", "-m", path], None)?;
        if let Some(version) = out.lines().next().and_then(|l| l.rsplit(' ').next()) {
            toolchains.insert(version.to_string());
        }
        let found = go_modules(&out);
        if found.is_empty() {
            bail!("{path} lists no modules, so nothing was checked");
        }
        modules.extend(found);
    }
    let mut packages = Vec::new();
    for (name, version) in modules {
        let dir = module_dir(&cache, &name, &version);
        if !dir.is_dir() {
            bail!("{name} {version} is built in but not in the Go module cache (`go mod download {name}@{version}`)");
        }
        packages.push(Package {
            source: format!("https://pkg.go.dev/{name}@{version}"),
            licence: "see the text".to_string(),
            named_file: None,
            authors: Vec::new(),
            name,
            version,
            dir,
        });
    }
    Ok((
        packages,
        toolchains.into_iter().collect::<Vec<_>>().join(", "),
    ))
}

/// The Go standard library and runtime are inside every Go program. The toolchain folder holds many other notices, of
/// tools that are in no program, so only its own two files are taken.
fn go_runtime_notice(versions: &str) -> Result<String> {
    let root = go_env("GOROOT")?;
    let mut out = format!(
        "\n{}\nApplies to: the Go standard library and runtime ({versions})\nFile: LICENSE\n{}\n\n{}\n",
        "=".repeat(80),
        "-".repeat(80),
        read_text(&root.join("LICENSE"))?
    );
    let patents = root.join("PATENTS");
    if patents.is_file() {
        out.push_str(&format!("\n{}\n", read_text(&patents)?));
    }
    Ok(out)
}

// ------------------------------------------------------------------ what is written

fn write(out: &Path, name: &str, contents: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(out)?;
    let path = out.join(name);
    std::fs::write(&path, contents)
        .with_context(|| format!("{} could not be written", path.display()))?;
    Ok(path)
}

/// Write the notices the installer ships into `out`. Returns the files.
pub(crate) fn write_for_installer(repo_root: &Path, out: &Path) -> Result<Vec<PathBuf>> {
    let mut used = BTreeSet::new();
    let mut files = Vec::new();

    for (file, title, manifest, roots) in [
        (
            "rust-service-and-tools.txt",
            "Rust crates built into dnetd and dnetctl",
            "Cargo.toml",
            &["dnetd", "dnetctl"][..],
        ),
        (
            "rust-window.txt",
            "Rust crates built into the tray and window program",
            "apps/dnet-tray/src-tauri/Cargo.toml",
            &["dnet-tray"][..],
        ),
    ] {
        let packages = rust_packages(&cargo_metadata(repo_root, manifest, PLATFORM)?, roots)?;
        let text = render(title, &packages, RUST_WITHOUT_TEXT, &mut used)?;
        files.push(write(out, file, &text)?);
    }

    let packages = npm_packages(&repo_root.join("apps/dnet-tray"), &["svelte"])?;
    let text = render(
        "JavaScript packages the window's page is built from",
        &packages,
        NPM_WITHOUT_TEXT,
        &mut used,
    )?;
    files.push(write(out, "javascript-window.txt", &text)?);

    for source in GO_SOURCES {
        let program = repo_root
            .join("vendor")
            .join(source.dest)
            .join(source.binary);
        let (packages, toolchain) = go_packages(&[program])?;
        let title = format!("Go modules built into {}", source.binary);
        let mut text = render(&title, &packages, &[], &mut used)?;
        text.push_str(&go_runtime_notice(&toolchain)?);
        files.push(write(out, &format!("go-{}.txt", source.dest), &text)?);
    }

    // The Rust standard library is in every Rust program; the compiler's own installation says whose it is.
    let sysroot = capture("rustc", &["--print", "sysroot"], None)?;
    let std_notices = Path::new(sysroot.trim()).join("share/doc/rust/COPYRIGHT-library.html");
    let std_text = std::fs::read_to_string(&std_notices).with_context(|| {
        format!(
            "the Rust standard library's notices are not at {}",
            std_notices.display()
        )
    })?;
    files.push(write(out, "rust-standard-library.html", &std_text)?);

    check_all_used(&used, &[RUST_WITHOUT_TEXT, NPM_WITHOUT_TEXT])?;
    Ok(files)
}

/// Write the notices for the Linux server programs, which are release files of their own, to `to`.
pub(crate) fn write_for_server_programs(
    repo_root: &Path,
    built: &Path,
    arches: &[&str],
    to: &Path,
) -> Result<()> {
    let mut all = String::new();
    let mut used = BTreeSet::new();
    for source in GO_SOURCES {
        let programs: Vec<PathBuf> = arches
            .iter()
            .map(|arch| built.join(crate::server_cores::asset_name(source.dest, arch)))
            .collect();
        let own = repo_root.join("vendor").join(source.dest).join("LICENSE");
        let (packages, toolchain) = go_packages(&programs)?;
        let title = format!("{}-linux-*: the program's own licence", source.dest);
        all.push_str(&format!("{title}\n\n{}\n\n", read_text(&own)?));
        let title = format!("Go modules built into {}-linux-*", source.dest);
        all.push_str(&render(&title, &packages, &[], &mut used)?);
        all.push_str(&go_runtime_notice(&toolchain)?);
        all.push('\n');
    }
    std::fs::write(to, all).with_context(|| format!("{} could not be written", to.display()))?;
    Ok(())
}

/// One file with the licences of everything built into the phone app, for its package and for the release page.
/// `core` is the connection core's library out of the package, which lists its own Go modules.
pub(crate) fn write_for_android(repo_root: &Path, core: &Path, to: &Path) -> Result<()> {
    let mut used = BTreeSet::new();
    let texts = Path::new(capture("rustc", &["--print", "sysroot"], None)?.trim())
        .join("share/doc/rust/licenses");
    let mut all = String::from(
        "DNet for Android is free software, GPL-3.0-or-later.\n\
         Source: https://github.com/nikhlgoel/dnet-engine\n\n\
         It carries the work of others, listed here with their licences.\n\n",
    );

    all.push_str("The connection core (libbox), with its own added term about its name. This copy is changed;\n");
    all.push_str("the changes are in crates/xtask/scripts/build-android-core.sh.\n\n");
    all.push_str(&read_text(&repo_root.join("vendor/primary-core/LICENSE"))?);
    let (packages, toolchain) = go_packages(&[core.to_path_buf()])?;
    all.push_str(&render(
        "Go modules built into libbox",
        &packages,
        &[],
        &mut used,
    )?);
    all.push_str(&go_runtime_notice(&toolchain)?);

    let metadata = cargo_metadata(repo_root, "Cargo.toml", ANDROID_PLATFORM)?;
    let packages = rust_packages(&metadata, &["dnet-mobile"])?;
    all.push_str(&render(
        "Rust crates built into libdnet_mobile",
        &packages,
        ANDROID_RUST_WITHOUT_TEXT,
        &mut used,
    )?);
    let packages = npm_packages(&repo_root.join("apps/dnet-tray"), &["svelte"])?;
    all.push_str(&render(
        "JavaScript packages the app's page is built from",
        &packages,
        NPM_WITHOUT_TEXT,
        &mut used,
    )?);

    all.push_str("\nScripts for removing adverts inside pages\n\n");
    all.push_str("uBlock Origin 1.78.2, GPL-3.0: https://github.com/gorhill/uBlock\n");
    all.push_str("Brave adblock-resources, MPL-2.0 (https://mozilla.org/MPL/2.0/): https://github.com/brave/adblock-resources\n");

    all.push_str("\nJava and Kotlin libraries, Apache-2.0\n\n");
    for (name, source) in ANDROID_LIBRARIES {
        all.push_str(&format!("{name}: {source}\n"));
    }
    for licence in ["Apache-2.0.txt", "GPL-3.0-or-later.txt"] {
        all.push_str(&format!(
            "\n{}\n{licence}\n\n{}\n",
            "=".repeat(80),
            read_text(&texts.join(licence))?
        ));
    }

    check_all_used(&used, &[ANDROID_RUST_WITHOUT_TEXT])?;
    if let Some(folder) = to.parent() {
        std::fs::create_dir_all(folder)?;
    }
    std::fs::write(to, all).with_context(|| format!("{} could not be written", to.display()))
}

/// `cargo xtask android-notices <libbox.so> <file>`.
pub(crate) fn run_android(repo_root: &Path, args: &[String]) -> Result<()> {
    let [core, to] = args else {
        bail!("usage: cargo xtask android-notices <libbox.so> <file>");
    };
    write_for_android(repo_root, Path::new(core), Path::new(to))
}

/// `cargo xtask third-party-notices <folder>`: write what the installer would ship, to read it.
pub(crate) fn run(repo_root: &Path, args: &[String]) -> Result<()> {
    let [folder] = args else {
        bail!("usage: cargo xtask third-party-notices <folder>");
    };
    for file in write_for_installer(repo_root, Path::new(folder))? {
        println!(
            "{}  {} bytes",
            file.display(),
            std::fs::metadata(&file)?.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(root: &Path, name: &str, files: &[(&str, &str)]) -> Package {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in files {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Package {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            licence: "MIT".to_string(),
            source: format!("https://example.test/{name}"),
            dir,
            named_file: None,
            authors: vec!["A Person".to_string()],
        }
    }

    /// Every library the phone app's build asks for is named in its notices.
    #[test]
    fn every_android_library_the_build_asks_for_is_listed() {
        let build = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../apps/dnet-android/app/build.gradle.kts"),
        )
        .unwrap();
        let asked: Vec<&str> = build
            .lines()
            .filter_map(|line| line.trim().strip_prefix("implementation(\""))
            .filter_map(|rest| rest.split('"').next())
            .filter_map(|dependency| dependency.rsplit_once(':').map(|(name, _)| name))
            .collect();
        assert!(
            !asked.is_empty(),
            "no dependency was read, so nothing was checked"
        );
        for name in asked {
            assert!(
                ANDROID_LIBRARIES.iter().any(|(listed, _)| *listed == name),
                "{name} is in the app and not in its notices"
            );
        }
    }

    fn rendered(packages: &[Package], exceptions: Exceptions) -> Result<String> {
        render("Title", packages, exceptions, &mut BTreeSet::new())
    }

    #[test]
    fn a_package_without_a_licence_text_stops_the_build_and_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let packages = [
            package(dir.path(), "good", &[("LICENSE", "text")]),
            package(
                dir.path(),
                "bare",
                &[("README.md", "hello"), ("license.rs", "code")],
            ),
        ];
        let error = rendered(&packages, &[]).unwrap_err().to_string();
        assert!(error.contains("bare 1.0.0"), "{error}");
        assert!(!error.contains("good"), "{error}");
    }

    #[test]
    fn a_text_two_packages_share_is_written_once_and_names_both() {
        let dir = tempfile::tempdir().unwrap();
        let packages = [
            package(dir.path(), "one", &[("LICENSE", "The same text\r\n")]),
            package(dir.path(), "two", &[("LICENSE-MIT", "The same text\n\n")]),
        ];
        let out = rendered(&packages, &[]).unwrap();
        assert_eq!(out.matches("The same text").count(), 1, "{out}");
        assert!(out.contains("Applies to: one 1.0.0, two 1.0.0"), "{out}");
    }

    #[test]
    fn licences_further_in_and_in_a_licences_folder_are_included_and_test_data_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let packages = [package(
            dir.path(),
            "carries",
            &[
                ("LICENSES/MIT.txt", "top text"),
                ("vendored/COPYING", "inner text"),
                ("testdata/LICENSE", "test text"),
            ],
        )];
        let out = rendered(&packages, &[]).unwrap();
        assert!(
            out.contains("top text") && out.contains("inner text"),
            "{out}"
        );
        assert!(!out.contains("test text"), "{out}");
    }

    /// A licence further in is not the package's own.
    #[test]
    fn only_a_licence_further_in_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let packages = [package(dir.path(), "inner", &[("x/LICENSE", "text")])];
        assert!(rendered(&packages, &[]).is_err());
    }

    #[test]
    fn a_listed_exception_is_stated_and_no_copyright_line_is_made_up() {
        let dir = tempfile::tempdir().unwrap();
        let packages = [
            package(dir.path(), "bare", &[]),
            package(dir.path(), "borrows", &[]),
            package(dir.path(), "lends", &[("LICENSE", "lent text")]),
        ];
        const LIST: Exceptions = &[
            ("bare", Instead::Mit),
            ("borrows", Instead::TextOf("lends")),
        ];
        let mut used = BTreeSet::new();
        let out = render("Title", &packages, LIST, &mut used).unwrap();
        assert!(
            out.contains("Ships no licence file. The MIT terms below apply"),
            "{out}"
        );
        assert!(out.contains("A Person"), "{out}");
        assert!(out.contains("Permission is hereby granted"), "{out}");
        assert!(
            out.contains("Applies to: borrows 1.0.0, lends 1.0.0"),
            "{out}"
        );
        assert!(!out.contains("Copyright (c)"), "{out}");
        assert!(check_all_used(&used, &[LIST]).is_ok());
    }

    #[test]
    fn a_stale_exception_stops_the_build() {
        let dir = tempfile::tempdir().unwrap();
        const LIST: Exceptions = &[("has", Instead::Mit)];
        let packages = [package(dir.path(), "has", &[("LICENSE", "text")])];
        assert!(rendered(&packages, LIST).is_err(), "it ships a file now");
        assert!(
            check_all_used(&BTreeSet::new(), &[LIST]).is_err(),
            "it is not built in any more"
        );
    }

    #[test]
    fn an_empty_list_of_packages_is_not_a_pass() {
        assert!(rendered(&[], &[]).is_err());
    }

    #[test]
    fn only_what_is_linked_in_is_listed_from_cargo() {
        let node = |id: &str, deps: &str| format!(r#"{{"id":"{id}","deps":[{deps}]}}"#);
        let dep =
            |id: &str, kind: &str| format!(r#"{{"pkg":"{id}","dep_kinds":[{{"kind":{kind}}}]}}"#);
        let listed = |id: &str, source: &str| {
            format!(
                r#"{{"id":"{id}","name":"{id}","version":"1","source":{source},"license":"MIT","license_file":null,"authors":[],"manifest_path":"/r/{id}/Cargo.toml"}}"#
            )
        };
        let metadata = format!(
            r#"{{"packages":[{},{},{},{},{},{}],"resolve":{{"nodes":[{},{},{},{},{},{}]}}}}"#,
            listed("app", "null"),
            listed("ours", "null"),
            listed("linked", "\"reg\""),
            listed("deeper", "\"reg\""),
            listed("build-only", "\"reg\""),
            listed("test-only", "\"reg\""),
            node(
                "app",
                &[dep("ours", "null"), dep("build-only", "\"build\"")].join(",")
            ),
            node(
                "ours",
                &[dep("linked", "null"), dep("test-only", "\"dev\"")].join(",")
            ),
            node("linked", &dep("deeper", "null")),
            node("deeper", ""),
            node("build-only", ""),
            node("test-only", ""),
        );
        let names: Vec<String> = rust_packages(&metadata, &["app"])
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["deeper", "linked"]);
        assert!(rust_packages(&metadata, &["no-such"]).is_err());
    }

    #[test]
    fn the_page_is_what_it_lists_to_run_plus_the_runtime_and_what_those_need() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write(
            "package.json",
            r#"{"dependencies":{"@scope/runs":"^1"},"devDependencies":{"tool":"^1","svelte":"^5"}}"#,
        );
        for (name, json) in [
            ("@scope/runs", r#"{"version":"1.0.0","license":"MIT"}"#),
            (
                "svelte",
                r#"{"version":"5.0.0","dependencies":{"needed":"^1"}}"#,
            ),
            ("needed", r#"{"version":"2.0.0","author":{"name":"B"}}"#),
            ("tool", r#"{"version":"3.0.0"}"#),
        ] {
            write(&format!("node_modules/{name}/package.json"), json);
        }
        let found: Vec<String> = npm_packages(dir.path(), &["svelte"])
            .unwrap()
            .into_iter()
            .map(|p| format!("{} {}", p.name, p.version))
            .collect();
        assert_eq!(found, ["@scope/runs 1.0.0", "needed 2.0.0", "svelte 5.0.0"]);
        assert!(npm_packages(dir.path(), &["absent"]).is_err());
    }

    #[test]
    fn go_modules_are_read_from_the_program_and_a_patched_one_keeps_its_name() {
        let out = "x.exe: go1.0\n\tpath\ta/b\n\tmod\ta/b\tv0\t\n\
                   \tdep\tgithub.com/Some/Thing\tv1.2.3\th1:x=\n\
                   \tdep\texample.test/patched\tv0.9.0\n\t=>\t../.patched\t(devel)\t\n\
                   \tdep\texample.test/old\tv1.0.0\n\t=>\texample.test/new\tv2.0.0\th1:y=\n\
                   \tbuild\tGOOS=windows\n";
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            go_modules(out),
            [
                pair("github.com/Some/Thing", "v1.2.3"),
                pair("example.test/patched", "v0.9.0"),
                pair("example.test/new", "v2.0.0"),
            ]
        );
        assert_eq!(
            module_dir(Path::new("c"), "github.com/Some/Thing", "v1.2.3"),
            Path::new("c").join("github.com/!some/!thing@v1.2.3")
        );
    }
}
