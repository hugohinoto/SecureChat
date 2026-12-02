use matrix_sdk_crypto::{
    olm::InboundGroupSession,
    store::CryptoStore,
};
use matrix_sdk_indexeddb::IndexeddbCryptoStore;
use ruma::RoomId;
use wasm_bindgen::prelude::*;

fn js_error(message: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&message.to_string())
}

async fn advance_session(
    store: &IndexeddbCryptoStore,
    room_id: &RoomId,
    session_id: &str,
    next_index: u32,
) -> Result<bool, JsValue> {
    let Some(current) = store
        .get_inbound_group_session(room_id, session_id)
        .await
        .map_err(js_error)?
    else {
        return Ok(false);
    };

    if current.session_id() != session_id {
        return Err(js_error("Stored Megolm session ID did not match the requested session."));
    }

    let current_index = current.first_known_index();
    // A previous interrupted attempt may already have committed a later ratchet.
    // Never move the stored session backwards or fail a safely completed retry.
    if current_index >= next_index {
        // An already-advanced session is safe to leave untouched. A lower
        // index is never written back over a newer ratchet.
        return Ok(true);
    }

    let exported = current.export_at_index(next_index).await;
    let advanced = InboundGroupSession::from_export(&exported).map_err(js_error)?;
    if advanced.session_id() != session_id || advanced.first_known_index() != next_index {
        return Err(js_error("The SDK did not produce the exact requested Megolm ratchet index."));
    }

    store
        .save_inbound_group_sessions(vec![advanced], None)
        .await
        .map_err(js_error)?;

    let persisted = store
        .get_inbound_group_session(room_id, session_id)
        .await
        .map_err(js_error)?
        .ok_or_else(|| js_error("The advanced Megolm session was not persisted."))?;

    if persisted.session_id() != session_id || persisted.first_known_index() < next_index {
        return Err(js_error("The persisted Megolm session did not advance to the requested index."));
    }

    Ok(true)
}

/// Advance a stored inbound Megolm session so indexes earlier than the
/// requested next index are no longer decryptable from this device's crypto
/// store.
///
/// This function intentionally opens the same encrypted IndexedDB store used
/// by OlmMachine. The caller must close OlmMachine before invoking it and
/// reopen OlmMachine after it resolves. The local decrypted-history cache is
/// maintained separately by SecureChat.
#[wasm_bindgen]
pub async fn advance_inbound_megolm_session(
    store_prefix: String,
    passphrase: String,
    room_id: String,
    session_id: String,
    next_index: u32,
) -> Result<bool, JsValue> {
    if store_prefix.is_empty()
        || store_prefix.len() > 256
        || passphrase.is_empty()
        || session_id.is_empty()
        || session_id.len() > 256
        || next_index == 0
    {
        return Err(js_error("Invalid arguments for inbound Megolm ratchet advancement."));
    }

    let parsed_room_id = RoomId::parse(&room_id).map_err(js_error)?;
    let store = IndexeddbCryptoStore::open_with_passphrase(&store_prefix, &passphrase)
        .await
        .map_err(js_error)?;

    let result = advance_session(&store, &parsed_room_id, &session_id, next_index).await;
    let close_result = store.close().await.map_err(js_error);

    match (result, close_result) {
        (Ok(advanced), Ok(())) => Ok(advanced),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}
