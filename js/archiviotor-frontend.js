/**
 * ArchivioTOR Frontend JS — v1.1.0
 * Handles the "Verify now" badge on signed posts.
 * Uses nobleEd25519.verifyAsync + nobleEd25519.etc.hexToBytes
 * All verification is local — no private key, no external servers.
 */
(function () {
  'use strict';

  const ed      = window.nobleEd25519;
  const fromHex = (h) => ed.etc.hexToBytes(h);

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.archiviotor-badge').forEach(function (badge) {
      const btn       = badge.querySelector('.at-verify-btn');
      const status    = badge.querySelector('.at-status');
      if (!btn || !status) return;

      const pubkey    = badge.dataset.pubkey;
      const signature = badge.dataset.signature;
      const postId    = badge.dataset.postId;

      btn.addEventListener('click', async function () {
        btn.disabled = true;
        status.textContent = 'Fetching canonical message…';
        status.className   = 'at-status at-pending';

        try {
          // Fetch canonical message from REST – same origin, no external servers
          const restUrl = (window.ArchivioTOR_Frontend || {}).rest_url || '/wp-json/archiviotor/v1/';
          const resp    = await fetch(restUrl + 'message/' + postId, { credentials: 'omit' });
          if (!resp.ok) throw new Error('Server returned HTTP ' + resp.status);
          const data    = await resp.json();

          status.textContent = 'Verifying signature…';
          const msgBytes = new TextEncoder().encode(data.message);
          const valid    = await ed.verifyAsync(fromHex(signature), msgBytes, fromHex(pubkey));

          if (valid) {
            status.textContent = '✔ Signature valid';
            status.className   = 'at-status at-ok';
            btn.textContent    = 'Verified ✔';
          } else {
            status.textContent = '✘ Invalid signature';
            status.className   = 'at-status at-fail';
            btn.textContent    = 'Verify now';
            btn.disabled       = false;
          }
        } catch (e) {
          status.textContent = '✘ Error: ' + e.message;
          status.className   = 'at-status at-fail';
          btn.textContent    = 'Retry';
          btn.disabled       = false;
        }
      });
    });
  });
})();
