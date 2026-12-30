# core first: it links nothing of the project's, and canonicaljson links it (core::utf8_is_valid).
subdir('core')
subdir('crypto')
# canonicaljson before auth: auth links it (Identity.cpp).
subdir('canonicaljson')
subdir('auth')
# oauth after auth: it links auth (device_id_is_valid), canonicaljson and crypto.
subdir('oauth')
# http and platform before email, and email before config: config validation
# calls email's address and relay-URL checks, and email sends through libcurl.
subdir('http')
subdir('platform')
# net before email: email's relay check uses net::is_loopback_ip_literal (shared with appservice).
subdir('net')
subdir('email')
# observability before config: config validation asks `admin_surface_is_safe` (G3, ADR-0887).
subdir('observability')
subdir('config')
subdir('database')
subdir('rooms')
subdir('events')
subdir('identity')
subdir('federation')
subdir('ipc')
subdir('appservice')
subdir('homeserver')
subdir('media')
subdir('push')
subdir('sync')
subdir('trust_safety')

subdir('federation_worker')

server_exe = executable(
  'merovingian-server',
  sources: files('main.cpp'),
  include_directories: inc,
  dependencies: [thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
  link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
  install: true,
)

executable(
  'merovingian-db-migrate',
  sources: files('db_migrate.cpp'),
  include_directories: inc,
  dependencies: [thread_dep, libpq_dep, sqlite_dep],
  link_with: [config_lib, canonicaljson_lib, database_lib, oauth_lib, observability_lib, platform_lib],
  install: true,
)

# Out-of-process, sandboxed image thumbnail worker. Built only when the system
# image codecs are available; when they are not, the server degrades gracefully
# (a thumbnail request then gets 404, never the original media bytes).
libpng_dep = dependency('libpng16', required: false)
turbojpeg_dep = dependency('libturbojpeg', required: false)
thumbnail_worker_available = libpng_dep.found() and turbojpeg_dep.found()
thumbnail_worker_exe = []
if thumbnail_worker_available
  thumbnail_worker_exe = executable(
    'merovingian-thumbnail-worker',
    sources: files('media/DecoderHardening.cpp', 'media/DecoderHardeningOps.cpp', 'media/Thumbnailer.cpp', 'media/thumbnail_worker_main.cpp'),
    include_directories: inc,
    dependencies: [libpng_dep, turbojpeg_dep],
    link_with: [core_lib, platform_lib],
    # --version and the library report (0.12.45): the TurboJPEG API has no runtime version call,
    # so the worker reports the libjpeg-turbo version pkg-config found.
    cpp_args: ['-DMEROVINGIAN_VERSION="' + meson.project_version() + '"',
               '-DMEROVINGIAN_TURBOJPEG_BUILD_VERSION="' + turbojpeg_dep.version() + '"'],
    install: true,
    install_dir: get_option('libexecdir') / 'merovingian',
  )
endif
