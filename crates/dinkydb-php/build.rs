fn main() {
    // PHP Zend symbols (`_emalloc`, `_zend_new_array`, `zend_register_internal_class_ex`, etc.)
    // live inside the host `php8.5` / `php-fpm8.5` executable and resolve at `dlopen("dinkydb.so")`.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,--unresolved-symbols=ignore-all");
    } else if target_os == "macos" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-undefined,dynamic_lookup");
    }
}
