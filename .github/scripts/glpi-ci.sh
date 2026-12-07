#!/usr/bin/env bash
# =============================================================================
# PGN GLPI Plugin Suite - helper CI untuk GLPI asli di Docker
# Taruh di setiap repo plugin sebagai: .github/scripts/glpi-ci.sh
# Dipanggil oleh .github/workflows/ci.yml (job glpi-install & glpi-upgrade).
# Bisa juga dijalankan lokal (Linux/WSL dengan Docker):
#   bash .github/scripts/glpi-ci.sh start
#   bash .github/scripts/glpi-ci.sh package . /tmp/pkg
#   bash .github/scripts/glpi-ci.sh deploy /tmp/pkg <key>
#   docker exec glpi php bin/console plugin:install <key> --force -u glpi
# =============================================================================
set -euo pipefail

GLPI_IMAGE="${GLPI_IMAGE:-glpi/glpi:11.0.13}"
MARIADB_IMAGE="${MARIADB_IMAGE:-mariadb:11.4}"
NET="${CI_NET:-pgn-glpi-ci}"
DB_PASS="glpi_ci_password"
GLPI_URL="${GLPI_URL:-http://localhost:8080}"
GLPI_ROOT="/var/www/glpi"
GLPI_LOG_DIR="/var/glpi/logs"
# false = smoke test HTTP hanya memberi peringatan; ubah ke true setelah semua halaman bersih
SMOKE_STRICT="${SMOKE_STRICT:-false}"

die() { echo "::error::$*"; exit 1; }

cmd_start() {
  docker network create "$NET" >/dev/null
  docker run -d --name mariadb --network "$NET" \
    -e MARIADB_ROOT_PASSWORD="$DB_PASS" \
    -e MARIADB_DATABASE=glpidb \
    -e MARIADB_USER=glpi_user \
    -e MARIADB_PASSWORD="$DB_PASS" \
    "$MARIADB_IMAGE" >/dev/null

  echo "Menunggu MariaDB..."
  for _ in $(seq 1 30); do
    docker exec mariadb mariadb-admin ping -h 127.0.0.1 -u root -p"$DB_PASS" --silent 2>/dev/null && break
    sleep 2
  done

  docker run -d --name glpi --network "$NET" -p 8080:80 \
    -e TIMEZONE=Asia/Jakarta \
    -e GLPI_DB_HOST=mariadb \
    -e GLPI_DB_PORT=3306 \
    -e GLPI_DB_NAME=glpidb \
    -e GLPI_DB_USER=glpi_user \
    -e GLPI_DB_PASSWORD="$DB_PASS" \
    "$GLPI_IMAGE" >/dev/null

  echo "Menunggu auto-install GLPI ($GLPI_IMAGE)..."
  local ready=0
  for _ in $(seq 1 60); do
    docker exec glpi test -f /var/glpi/config/config_db.php 2>/dev/null && { ready=1; break; }
    sleep 5
  done
  [ "$ready" = 1 ] || { docker logs glpi --tail 200; die "GLPI tidak selesai auto-install (config_db.php tidak muncul)"; }

  # database:update idempotent; menyerap sisa auto-install yang belum selesai
  ready=0
  for i in $(seq 1 12); do
    if docker exec glpi php bin/console database:update --force --no-interaction >/dev/null 2>&1; then
      ready=1; break
    fi
    echo "database:update belum siap ($i/12)..."; sleep 5
  done
  [ "$ready" = 1 ] || die "database:update gagal setelah 12 percobaan"

  # Kosongkan log agar pengecekan error hanya melihat apa yang dipicu plugin
  docker exec -u root glpi sh -c "mkdir -p $GLPI_LOG_DIR && : > $GLPI_LOG_DIR/php-errors.log" || true
  docker exec glpi php bin/console --version --no-interaction
}

# package <src_dir> <dest_dir> : salin plugin tanpa file dev, pasang dependensi produksi
cmd_package() {
  local src="$1" dest="$2"
  rm -rf "$dest"; mkdir -p "$dest"
  ( cd "$src" && tar --exclude=.git --exclude=.github --exclude=tests --exclude=node_modules \
      --exclude=vendor --exclude='graphify-out' -cf - . ) | ( cd "$dest" && tar -xf - )
  # composer only when composer.json requires a package (not just php / ext-*): that is how the plugins'
  # release zips are built. GLPI autoloads a plugin's src/ itself. composer.json validity is checked in
  # hygiene / php-quality on HEAD; older release tags may carry an invalid one (owner decision 2026-12-07).
  if [ -f "$dest/composer.json" ] && needs_composer "$dest/composer.json"; then
    ( cd "$dest" && composer install --no-dev --no-progress --prefer-dist --optimize-autoloader --no-interaction )
  elif [ -f "$dest/composer.json" ]; then
    echo "composer.json requires no package: composer install skipped"
  fi
}

# needs_composer <composer.json> : exit 0 when it requires a package other than php / ext-*
needs_composer() {
  php -r '$c = json_decode((string) file_get_contents($argv[1]), true);
    $r = is_array($c) && is_array($c["require"] ?? null) ? $c["require"] : [];
    foreach (array_keys($r) as $k) { if ($k !== "php" && strncmp($k, "ext-", 4) !== 0) { exit(0); } }
    exit(1);' "$1"
}

# deploy <pkg_dir> <key> : ganti isi plugins/<key> di container dengan paket
cmd_deploy() {
  local pkg="$1" key="$2"
  docker exec -u root glpi rm -rf "$GLPI_ROOT/plugins/$key"
  docker exec -u root glpi mkdir -p "$GLPI_ROOT/plugins/$key"
  docker cp "$pkg/." "glpi:$GLPI_ROOT/plugins/$key"
  docker exec -u root glpi chown -R www-data:www-data "$GLPI_ROOT/plugins/$key"
}

# smoke <key> : setiap front/*.php plugin tidak boleh 5xx (tanpa login -> harus redirect/login)
cmd_smoke() {
  local key="$1" bad=0 code page
  local pages
  pages=$(docker exec glpi sh -c "cd $GLPI_ROOT/plugins/$key && ls front/*.php 2>/dev/null" || true)
  [ -n "$pages" ] || { echo "Tidak ada front/*.php, smoke test dilewati"; return 0; }
  for page in $pages; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$GLPI_URL/plugins/$key/$page" || echo 000)
    printf '%s  %s\n' "$code" "$page"
    case "$code" in 5*|000) bad=$((bad+1)) ;; esac
  done
  if [ "$bad" -gt 0 ]; then
    if [ "$SMOKE_STRICT" = true ]; then die "$bad halaman plugin mengembalikan 5xx"; fi
    echo "::warning::$bad halaman plugin mengembalikan 5xx tanpa login (SMOKE_STRICT=false, belum memblokir)"
  fi
}

# logs-clean <key> : gagal jika php-errors.log memuat error dari kode plugin
cmd_logs_clean() {
  local key="$1"
  local cls
  cls="$(echo "${key:0:1}" | tr '[:lower:]' '[:upper:]')${key:1}"
  local hits
  # Satu-satunya pesan yang dikecualikan: pemberitahuan GLPI sendiri saat file plugin diganti
  # versi baru (Plugin.php "version changed ... update process has to be launched"). Itu langkah
  # normal setiap upgrade, bukan error plugin.
  hits=$(docker exec glpi sh -c "cat $GLPI_LOG_DIR/php-errors.log 2>/dev/null" \
    | grep -iE "plugins/$key/|GlpiPlugin.{1,2}$cls|Plugin$cls|\"$key\"" \
    | grep -vF "version changed. It has been deactivated as its update process has to be launched" || true)
  local deprecated others
  deprecated=$(printf '%s\n' "$hits" | grep -ciE 'deprecat' || true)
  others=$(printf '%s\n' "$hits" | grep -viE 'deprecat' | grep -v '^$' || true)
  if [ "$deprecated" -gt 0 ]; then
    echo "::warning::$deprecated pesan deprecation dari plugin $key (belum memblokir)"
  fi
  if [ -n "$others" ]; then
    echo "$others" | tail -50
    die "php-errors.log memuat error/warning dari plugin $key"
  fi
  echo "php-errors.log bersih untuk plugin $key"
}

# clear-log : kosongkan php-errors.log. Dipakai glpi-upgrade setelah rilis lama terpasang, agar
# logs-clean hanya menilai upgrade ke HEAD, bukan peringatan yang memang ada di rilis lama.
cmd_clear_log() {
  docker exec -u root glpi sh -c ": > $GLPI_LOG_DIR/php-errors.log"
}

cmd_dump_logs() {
  docker logs glpi --tail 200 || true
  docker exec glpi sh -c "for f in $GLPI_LOG_DIR/*.log; do echo \"===== \$f\"; tail -100 \"\$f\"; done" || true
}

case "${1:-}" in
  start)       cmd_start ;;
  package)     cmd_package "$2" "$3" ;;
  deploy)      cmd_deploy "$2" "$3" ;;
  smoke)       cmd_smoke "$2" ;;
  logs-clean)  cmd_logs_clean "$2" ;;
  clear-log)   cmd_clear_log ;;
  dump-logs)   cmd_dump_logs ;;
  *) echo "usage: $0 {start|package SRC DEST|deploy PKG KEY|smoke KEY|logs-clean KEY|clear-log|dump-logs}"; exit 2 ;;
esac
