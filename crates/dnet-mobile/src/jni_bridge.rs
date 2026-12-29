// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — the door from Kotlin: `io.github.nikhlgoel.dnet.Core.call(command, args)`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;

/// A panic must not cross into Kotlin, where it would end the app and with it the tunnel.
#[no_mangle]
pub extern "system" fn Java_io_github_nikhlgoel_dnet_Core_call<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    command: JString<'local>,
    args: JString<'local>,
) -> jstring {
    let reply = catch_unwind(AssertUnwindSafe(|| {
        let command: String = env.get_string(&command).map(Into::into).unwrap_or_default();
        let args: String = env.get_string(&args).map(Into::into).unwrap_or_default();
        crate::call(&command, &args)
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"reason":"the app could not answer"}"#.to_owned());
    env.new_string(reply)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
