//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! Static file handlers — HTML pages embedded at compile time via `include_str!`.

use axum::response::Html;

/// The verify page HTML, embedded at compile time from `web/verify/index.html`.
const VERIFY_HTML: &str = include_str!("../../../../web/verify/index.html");

/// The receipt viewer page HTML, embedded at compile time from
/// `web/receipts/index.html`. Replaces the retired SvelteKit dashboard.
const RECEIPTS_HTML: &str = include_str!("../../../../web/receipts/index.html");

/// GET /verify — serve the self-contained attestation verifier page.
///
/// The page is compiled into the binary at build time; no runtime file dependency.
pub async fn verify_page_handler() -> Html<&'static str> {
    Html(VERIFY_HTML)
}

/// GET /receipts — serve the self-contained receipt viewer page.
///
/// The page is public HTML; the data it fetches (`GET /v1/receipts/{id}`)
/// remains org-scoped behind the Bearer-token middleware.
pub async fn receipts_page_handler() -> Html<&'static str> {
    Html(RECEIPTS_HTML)
}
