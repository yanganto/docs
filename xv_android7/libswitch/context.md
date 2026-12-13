# Context: Two native libs (.aar) with the same .so name on Android

Carried over from a claude.ai chat (2026-12-10/11). Antonio works on Lightway (Rust, Nix; use `nix develop -c` when there is a devshell).

## Goal
Ship two Android Archive (AAR) builds of a native lib that use the same `.so` name
(for example `libfoo.so`) in one Android app, and choose which one to use at runtime.

## What we found

### Build time
- Gradle merges every AAR's `jni/<abi>/` into the APK's `lib/<abi>/`.
  Two files with the same name fail the build: `2 files found with path 'lib/arm64-v8a/libfoo.so'`.
- `packaging { jniLibs { pickFirsts += "**/libfoo.so" } }` only keeps ONE file. It does not solve the problem.
- If both AARs have the same Java/Kotlin JNI wrapper class, you also get `Duplicate class`.
  Fix: move the wrapper into one shared module and keep the AARs native-only.

### Runtime
- JNI has no unload. Once a `.so` is loaded, it stays loaded until the process dies.
- A Java class binds to the first lib that provides its `Java_*` symbols. Loading another lib later does not rebind it.
- So there is no hot swap inside one process.

## Options
1. **Different names** (`libfoo_a.so` / `libfoo_b.so`) and `System.loadLibrary("foo_a" | "foo_b")`.
   Also set a different ELF SONAME, because the Android linker tracks libs by SONAME:
   `-C link-arg=-Wl,-soname,libfoo_a.so` (or `[lib] name = "foo_a"` in Cargo.toml).
2. **Same name, pick at startup**: lib A in `jniLibs/<abi>/libfoo.so`, lib B in
   `assets/libB/<abi>/libfoo.so`. At startup, copy B to `filesDir/libB/libfoo.so` and
   `System.load(absolutePath)`.
   - Load only one per process (same name and SONAME).
   - Load it before any other `.so` that lists `libfoo.so` as a dependency (DT_NEEDED).
   - Copy B again when the app version changes.
   - Fine for Play policy because B ships inside the APK. Downloading `.so` files from a server is not allowed.
3. **Separate process**: run the native code in a service with `android:process=":vpn"`.
   To switch: stop the service, kill that process, start it again with the other lib. The UI keeps running. Good fit for a VPN.
4. **Product flavors**: one `.so` per APK, same name, no runtime switch.

## Startup loader sketch (option 2)
```kotlin
fun loadNative(ctx: Context, useB: Boolean) {
    if (!useB) { System.loadLibrary("foo"); return }
    val abi = Build.SUPPORTED_ABIS.first()
    val out = File(ctx.filesDir, "libB/libfoo.so").apply { parentFile?.mkdirs() }
    if (!out.exists()) { // also re-copy on app version change
        ctx.assets.open("libB/$abi/libfoo.so").use { i -> out.outputStream().use { i.copyTo(it) } }
    }
    System.load(out.absolutePath)
}
```

## Suggested direction
Rename the libs and set their SONAMEs (option 1). Then pick at startup, or use the separate-process
pattern (option 3) so the tunnel service can restart with the other lib.
Use option 2 only if something needs the exact name `libfoo.so`.
