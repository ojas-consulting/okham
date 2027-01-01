//! `libdatabus.so`: the C side of `okham-databus` (ST-DAT.7). `include/databus.h` says
//! what every function does.
//!
//! This file only turns pointers into text and results into numbers. No panic gets out: C
//! could not handle it.

#![allow(unsafe_code)]

mod stream;

use okham_databus::taint::parse_taint;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use stream::{Failure, Stream};

/// What C knows as `db_ctx`.
pub struct Context(Mutex<Stream>);

/// The text at `pointer`, `None` for a null pointer.
///
/// # Safety
/// It is null, or a string with a NUL at its end that does not change during `'a`.
unsafe fn optional<'a>(pointer: *const c_char) -> Result<Option<&'a str>, Failure> {
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: not null, and the rest is what the caller promises.
    let text = unsafe { CStr::from_ptr(pointer) };
    text.to_str().map(Some).map_err(|_| Failure::Utf8)
}

/// Like [`optional`], but null is an error.
///
/// # Safety
/// The same.
unsafe fn required<'a>(pointer: *const c_char) -> Result<&'a str, Failure> {
    // SAFETY: the same promise.
    unsafe { optional(pointer) }?.ok_or(Failure::Null)
}

/// Run `action` with the stream of `ctx`, and turn what happens into a number.
///
/// # Safety
/// `ctx` is null or from `db_ctx_new`, and not freed.
unsafe fn with(
    ctx: *const Context,
    action: impl FnOnce(&mut Stream) -> Result<(), Failure>,
) -> c_int {
    // SAFETY: what the caller promises. Threads only share it, the lock does the rest.
    let context = unsafe { ctx.as_ref() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let context = context.ok_or(Failure::Null)?;
        let mut stream = context.0.lock().map_err(|_| Failure::Internal)?;
        action(&mut stream)
    }));
    match result.unwrap_or(Err(Failure::Internal)) {
        Ok(()) => 0,
        Err(failure) => failure.code(),
    }
}

/// See `databus.h`.
///
/// # Safety
/// Every pointer is null or a string with a NUL at its end.
#[no_mangle]
pub unsafe extern "C" fn db_ctx_new(
    task_id: *const c_char,
    step_id: *const c_char,
    output_mode: *const c_char,
    max_inline_bytes: usize,
) -> *mut Context {
    let new = || {
        // SAFETY: the promise of this function.
        let (task, step, mode) = unsafe {
            (
                optional(task_id)?,
                optional(step_id)?,
                optional(output_mode)?,
            )
        };
        Stream::new(task, step, mode, max_inline_bytes)
    };
    match catch_unwind(AssertUnwindSafe(new)) {
        Ok(Ok(stream)) => Box::into_raw(Box::new(Context(Mutex::new(stream)))),
        _ => std::ptr::null_mut(),
    }
}

/// See `databus.h`.
///
/// # Safety
/// `ctx` is null or from `db_ctx_new` and not freed. The others are null or a string with a
/// NUL at its end.
#[no_mangle]
pub unsafe extern "C" fn db_emit_record(
    ctx: *mut Context,
    schema_id: *const c_char,
    json_payload: *const c_char,
    taint: *const c_char,
) -> c_int {
    // SAFETY: the promise of this function.
    unsafe {
        with(ctx, |stream| {
            let taint = required(taint)?;
            stream.record(required(schema_id)?, required(json_payload)?, taint)
        })
    }
}

/// See `databus.h`.
///
/// # Safety
/// As for `db_emit_record`.
#[no_mangle]
pub unsafe extern "C" fn db_emit_error(
    ctx: *mut Context,
    error_code: *const c_char,
    category: *const c_char,
    message: *const c_char,
    error_number: c_int,
    exit_code: c_int,
    retryable: c_int,
    hint: *const c_char,
    details: *const c_char,
) -> c_int {
    // SAFETY: the promise of this function.
    unsafe {
        with(ctx, |stream| {
            let texts = (required(error_code)?, required(category)?);
            let mut error = stream::error(texts, required(message)?, optional(hint)?)?;
            error.errno = (error_number != 0).then_some(error_number);
            error.exit_code = (exit_code >= 0).then_some(exit_code);
            error.retryable = retryable != 0;
            stream.error(error, optional(details)?)
        })
    }
}

/// See `databus.h`.
///
/// # Safety
/// As for `db_emit_record`.
#[no_mangle]
pub unsafe extern "C" fn db_emit_handle(
    ctx: *mut Context,
    handle_uri: *const c_char,
    meta: *const c_char,
) -> c_int {
    // SAFETY: the promise of this function.
    unsafe {
        with(ctx, |stream| {
            stream.handle(required(handle_uri)?, optional(meta)?)
        })
    }
}

/// See `databus.h`.
///
/// # Safety
/// Both are null or a string with a NUL at its end.
#[no_mangle]
pub unsafe extern "C" fn db_pipe_propagate_taint(
    taint_a: *const c_char,
    taint_b: *const c_char,
) -> *mut c_char {
    let join = || {
        // SAFETY: the promise of this function.
        let (a, b) = unsafe { (required(taint_a).ok()?, required(taint_b).ok()?) };
        let joined = parse_taint(a)?.join(&parse_taint(b)?);
        CString::new(joined.to_json()).ok()
    };
    match catch_unwind(join) {
        Ok(Some(text)) => text.into_raw(),
        _ => std::ptr::null_mut(),
    }
}

/// See `databus.h`.
///
/// # Safety
/// `text` is null, or from `db_pipe_propagate_taint` and not freed.
#[no_mangle]
pub unsafe extern "C" fn db_string_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: `into_raw` made it.
        drop(unsafe { CString::from_raw(text) });
    }
}

/// See `databus.h`.
///
/// # Safety
/// `ctx` is null, or from `db_ctx_new` and not freed, and no other thread uses it.
#[no_mangle]
pub unsafe extern "C" fn db_ctx_free(ctx: *mut Context) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: `into_raw` made it.
    let context = unsafe { Box::from_raw(ctx) };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(stream) = context.0.into_inner() {
            stream.finish();
        }
    }));
}
