#!/data/data/com.termux/files/usr/bin/bash
# Deploys worker.js to Cloudflare from Termux (no wrangler needed). Keeps existing secrets + D1 binding.
# Needs: export CF_ACCOUNT_ID=...  and  export CF_API_TOKEN=...   (token: "Edit Cloudflare Workers" template)
set -e
cd "$(dirname "$0")"
# Remembers your Cloudflare details in ~/.vidro_cf. Asked only the first time.
F="$HOME/.vidro_cf"
[ -f "$F" ] && . "$F"
if [ -z "$CF_ACCOUNT_ID" ]; then read -r -p "Cloudflare Account ID: " CF_ACCOUNT_ID; fi
if [ -z "$CF_API_TOKEN" ]; then read -r -s -p "Cloudflare API token (hidden): " CF_API_TOKEN; echo; fi
printf 'CF_ACCOUNT_ID=%s\nCF_API_TOKEN=%s\n' "$CF_ACCOUNT_ID" "$CF_API_TOKEN" > "$F"
chmod 600 "$F"
cat > $HOME/vidro_meta.json <<'JSON'
{"main_module":"worker.js","compatibility_date":"2024-11-01",
 "bindings":[{"type":"d1","name":"DB","id":"dfe24a0b-ff23-4e86-99d0-362a7ea6b10b"}],
 "keep_bindings":["secret_text","plain_text"]}
JSON
curl -sS -X PUT "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/workers/scripts/vidro-license" \
  -H "Authorization: Bearer $CF_API_TOKEN" \
  -F "metadata=@$HOME/vidro_meta.json;type=application/json" \
  -F "worker.js=@worker.js;type=application/javascript+module" | head -c 600
echo
