#![no_main]
use libfuzzer_sys::fuzz_target;
use trustgrant_evaluate::SelectorContext;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let s = input.as_ref();

    let mut ctx = SelectorContext::new();

    // Try to insert various kind/value combinations
    // Use chunks of the input to derive kind and value
    let chunks: Vec<&str> = s.split('\0').collect();

    for chunk in chunks.iter() {
        if chunk.is_empty() {
            continue;
        }
        // Find a safe char boundary for splitting
        let mid = chunk.len() / 2;
        let safe_mid = chunk.floor_char_boundary(mid);

        let kind_str = if safe_mid > 0 && safe_mid < chunk.len() {
            &chunk[..safe_mid]
        } else {
            chunk
        };
        let value_str = if safe_mid > 0 && safe_mid < chunk.len() {
            &chunk[safe_mid..]
        } else {
            "fuzz-value"
        };

        // insert must never panic — Result is fine
        let _ = ctx.insert(kind_str, value_str);

        // Insert the same kind/value again — deduplication must not panic
        let _ = ctx.insert(kind_str, value_str);
    }

    // stable_key() must never panic and must be deterministic: two
    // evaluations of the same context produce the same outcome (the same
    // canonical key, or the same rejection for a truncated context).
    let forward_key = ctx.stable_key();
    assert_eq!(
        forward_key,
        ctx.stable_key(),
        "stable_key must be deterministic"
    );

    // Fail-closed invariant: rebuilding the same (kind, value) pairs in
    // reverse order must produce the SAME outcome. Within limits both
    // produce the identical key; when a collection limit is hit, both must
    // be REJECTED identically — never two different order-dependent keys.
    let mut reversed = SelectorContext::new();
    for chunk in chunks.iter().rev() {
        if chunk.is_empty() {
            continue;
        }
        let mid = chunk.len() / 2;
        let safe_mid = chunk.floor_char_boundary(mid);

        let kind_str = if safe_mid > 0 && safe_mid < chunk.len() {
            &chunk[..safe_mid]
        } else {
            chunk
        };
        let value_str = if safe_mid > 0 && safe_mid < chunk.len() {
            &chunk[safe_mid..]
        } else {
            "fuzz-value"
        };

        let _ = reversed.insert(kind_str, value_str);
    }

    match (forward_key, reversed.stable_key()) {
        (Ok(forward), Ok(reversed_key)) => assert_eq!(
            forward, reversed_key,
            "stable_key must be invariant under insertion order"
        ),
        // A truncated context is REJECTED for both insertion orders: the
        // surviving subset is order-dependent, so fail closed rather than
        // emit an order-dependent key.
        (Err(_), Err(_)) => {}
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
            panic!("truncation must be order-independent")
        }
    }
});
