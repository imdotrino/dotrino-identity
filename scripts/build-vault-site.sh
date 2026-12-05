#!/usr/bin/env bash
# Prepara vault/ para servirse en id.dotrino.com. Lo corre la forja (dotrino-forge) como build:
# `"dotrino": { "site": "id", "dist": "vault", "build": "bash scripts/build-vault-site.sh" }`.
# Antes vivía en .github/workflows/deploy-vault.yml.
#
# Cache-busting por deploy: versionar los imports (?v=<sha>) hace que cada deploy sea URL nueva,
# así el iframe nuevo llega enseguida aunque un borde guarde los .js viejos.
#
# Incluye lo VENDORIZADO (vendor/*/*.js) y no solo vault/*.js. Dos razones: el vendor cambia al
# subir un pilar y quedaba rancio, y —peor— si alguien pide un archivo NUEVO antes de que el
# deploy termine, el borde puede cachear ese 404 y el módulo no carga aunque el archivo ya esté
# publicado. Con la URL versionada, un 404 cacheado no puede alcanzar al deploy siguiente.
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(git rev-parse --short=8 HEAD)
# vault.js entra por import() (solo dentro del iframe; abierta directo, la página es la portada y
# no lo carga). Si este patrón deja de casar, el iframe se queda rancio: se para.
grep -q "import('./vault.js')" vault/index.html || { echo "build-vault-site: import('./vault.js') not found in vault/index.html" >&2; exit 1; }
sed -i "s|import('./vault.js')|import('./vault.js?v=$V')|" vault/index.html
# `..` y una carpeta más de hondo: la copia de @dotrino/opaque conserva la forma del paquete
# (`src/index.js` importa `../build/opaque.js`, que es el WASM), así que un patrón de un solo
# nivel dejaba justo ese archivo sin versionar.
sed -i -E "s|from '(\.\.?/[a-zA-Z0-9_/-]+\.js)'|from '\1?v=$V'|g" \
  vault/*.js vault/vendor/*/*.js vault/vendor/*/*/*.js
# El importmap también: cualquier ruta del vendor, no solo los `index.js`.
sed -i -E "s|\"(\./vendor/[a-zA-Z0-9_/-]+\.js)\"|\"\1?v=$V\"|g" vault/index.html
echo "build-vault-site: imports versioned with ?v=$V"
