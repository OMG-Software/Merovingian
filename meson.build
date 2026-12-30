project(
  'merovingian',
  'cpp',
  'c',
  version: '1.1.3',
  license: 'GPL-3.0-or-later',
  meson_version: '>=1.1.0',
  default_options: [
    'cpp_std=c++26',
    'warning_level=3',
    'werror=true',
  ],
)

cpp = meson.get_compiler('cpp')
thread_dep = dependency('threads')
# dladdr(3), which core::describe_library uses to tell a statically linked library from a
# shared object at runtime. In libc on glibc 2.34+, musl and the BSDs; libdl on older glibc.
dl_dep = dependency('dl', required: false)
libsodium_dep = dependency('libsodium', include_type: 'system', allow_fallback: false)
openssl_dep = dependency('openssl', include_type: 'system', allow_fallback: false)
# libpq.a requires pgcommon and pgport symbols that libpq.pc omits from
# Libs.private. Alpine ships the frontend (_shlib) variant separately;
# other distros use the plain library name. Prefer _shlib, fall back to plain.
_libpq          = dependency('libpq', include_type: 'system', allow_fallback: false)
# libpq's headers carry no version macro, so the version it was built against is the one
# pkg-config reported (database::library_versions).
libpq_build_version = _libpq.version()
# libpq.a requires pgcommon/pgport symbols that libpq.pc omits from Libs.private.
# Use static:true so we only add them when a .a file physically exists â€” this
# prevents false-positive detection of dynamic-only stubs on FreeBSD that the
# linker cannot then resolve. Alpine ships libpgcommon_shlib.a (frontend variant).
_pgcommon       = cpp.find_library('pgcommon_shlib', required: false, static: true)
if not _pgcommon.found()
  _pgcommon     = cpp.find_library('pgcommon', required: false, static: true)
endif
_pgport         = cpp.find_library('pgport_shlib', required: false, static: true)
if not _pgport.found()
  _pgport       = cpp.find_library('pgport', required: false, static: true)
endif
sqlite_dep = dependency(
  'sqlite3',
  fallback: ['sqlite3', 'sqlite3_dep'],
  default_options: ['default_library=static', 'warning_level=0', 'werror=false'],
)
yyjson_dep = dependency(
  'yyjson',
  version: '>=0.13.0',
  required: false,
  fallback: ['yyjson', 'yyjson_dep'],
)
# libcurl drives the federation outbound HTTP client. On regular builds the
# OS package provides it (allow_fallback defaults to false via static_curl_wrap
# option). For static-PIE builds (-Dstatic_curl_wrap=true) the vendored wrap
# is used instead: Alpine's system curl.a pulls in psl/idn2/unistring whose
# static archives are not shipped by Alpine, so the wrap (built with
# --without-libpsl --without-libidn2) is the only viable path.
libcurl_dep = dependency('libcurl', include_type: 'system',
    allow_fallback: get_option('static_curl_wrap'))
# From PostgreSQL 19 on, Alpine's libpq.pc asks a static link for libpq-oauth.a and, for it, the system libcurl.a. That
# would link a second curl, one that the pinned wrap is there to replace and the OSV check does not look at (ADR-0883),
# before the wrap's. So the static build names libpq's archives itself, and libpq-oauth.a takes the wrap's curl.
if get_option('static_curl_wrap')
  _libpq_links = [
    _libpq.partial_dependency(compile_args: true, includes: true),
    cpp.find_library('pq', static: true),
    cpp.find_library('pq-oauth', required: false, static: true),
    openssl_dep,
    libcurl_dep,
  ]
else
  _libpq_links = [_libpq]
endif
libpq_dep       = declare_dependency(dependencies: _libpq_links + [_pgcommon, _pgport])
resolv_dep = cpp.find_library('resolv', required: false)

warning_flags = [
  '-Wall',
  '-Wextra',
  '-Wpedantic',
  '-Wconversion',
  '-Wsign-conversion',
  '-Wshadow',
  '-Wnon-virtual-dtor',
  '-Wold-style-cast',
  '-Wcast-align',
  '-Wunused',
  '-Woverloaded-virtual',
  '-Wnull-dereference',
  '-Wdouble-promotion',
  '-Wformat=2',
  '-Wimplicit-fallthrough',
  '-Wno-c2y-extensions',
]

hardening_compile_flags = [
  '-fstack-protector-strong',
  '-fPIE',
  '-fvisibility=hidden',
  '-ftrivial-auto-var-init=zero',
  '-fstack-clash-protection',
  '-fcf-protection=full',
]

# -pie is added below for every hardened Linux, FreeBSD and OpenBSD build; the
# packaging scripts add their own as well:
#   Alpine/musl .deb: -static-pie (fully static PIE via cpp_link_args)
#   Fedora .rpm / FreeBSD .pkg: -pie (dynamic-libc PIE via cpp_link_args)
# -Wl,-z,noexecstack sets the PT_GNU_STACK ELF note; the kernel reads this on
# both static and dynamic ELF binaries, so it applies universally.
# -Wl,-z,relro/-z,now are requested wherever the startup self-check can pass,
# because it requires BIND_NOW. Meson's get_supported_link_arguments drops them
# for fully-static or non-ELF toolchains. NetBSD stays out: its server refuses
# to start regardless (ADR-0378).
noexecstack_flag = '-Wl,-z,noexecstack'
relro_now_flags = ['-Wl,-z,relro', '-Wl,-z,now']

hardening_link_flags = [noexecstack_flag]
if host_machine.system() in ['linux', 'freebsd', 'openbsd']
  # -pie makes the binary ET_DYN (PIE-linked). Combined with -fPIE on the objects
  # this allows the ELF probe to confirm PIE at runtime. FreeBSD's clang does not
  # link PIE by default, so a hardened BSD build that only the packaging script
  # made PIE was ET_EXEC everywhere else, release evidence included (ADR-0757).
  # The packaging scripts (build-*.sh) may also pass -pie or -static-pie; the
  # linker tolerates duplicates.
  hardening_link_flags += ['-pie']
  hardening_link_flags += relro_now_flags
endif

add_project_arguments(cpp.get_supported_arguments(warning_flags), language: 'cpp')

if get_option('hardening')
  if get_option('optimization') != '0'
    # Undefine any toolchain-default _FORTIFY_SOURCE before setting our own
    # value. Musl-based toolchains (e.g. Alpine) may predefine it as 2, and
    # -Werror treats the resulting macro redefinition as a hard error.
    hardening_compile_flags += ['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3']
  else
    # Meson's default buildtype is `debug`. Packaging paths pass
    # --buildtype=release explicitly (ADR-0148); say so for anyone else.
    warning('optimization=0: _FORTIFY_SOURCE is not defined, so merovingian-server will fail its ' +
            'startup hardening self-check and refuse to start. Configure with --buildtype=release ' +
            '(or debugoptimized) for a binary that can serve.')
  endif
  add_project_arguments(cpp.get_supported_arguments(hardening_compile_flags), language: 'cpp')
  add_project_link_arguments(cpp.get_supported_link_arguments(hardening_link_flags), language: 'cpp')
endif

inc = include_directories('include')

# Protocol version discovery shares the canonical package/build version.
add_project_arguments('-DMEROVINGIAN_VERSION="' + meson.project_version() + '"', language: 'cpp')

# Bake the installation sysconfdir so the binary can locate its default config
# without requiring an explicit --config flag.
_raw_sysconfdir = get_option('sysconfdir')
_sysconfdir = _raw_sysconfdir.startswith('/') ? _raw_sysconfdir : (get_option('prefix') / _raw_sysconfdir)
add_project_arguments('-DMEROVINGIAN_SYSCONFDIR="' + _sysconfdir + '"', language: 'cpp')

# Bake the libexecdir so the main server can locate helper binaries
# (merovingian-fed-worker) without requiring an explicit config entry.
_raw_libexecdir = get_option('libexecdir')
_libexecdir = _raw_libexecdir.startswith('/') ? _raw_libexecdir : (get_option('prefix') / _raw_libexecdir)
add_project_arguments('-DMEROVINGIAN_LIBEXECDIR="' + _libexecdir + '"', language: 'cpp')

subdir('src')
subdir('tests')
