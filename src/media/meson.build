media_sources = files(
  'ClamdScanner.cpp',
  'DecoderHardening.cpp',
  'DecoderHardeningOps.cpp',
  'LocalMediaRepository.cpp',
  'RuntimeMediaConfig.cpp',
  'Security.cpp',
  'ThumbnailCache.cpp',
  'Thumbnailer.cpp',
  'UrlPreview.cpp',
  'UrlPreviewCache.cpp',
)

# Install location of the out-of-process thumbnail worker, and the only path the
# runtime starts it from: no config key overrides it (ADR-0993). Tests pass an
# explicit path instead.
thumbnail_worker_install_path = get_option('prefix') / get_option('libexecdir') / 'merovingian' / 'merovingian-thumbnail-worker'

media_lib = static_library(
  'merovingian-media',
  media_sources,
  include_directories: inc,
  dependencies: [libsodium_dep],
  cpp_args: ['-DMEROVINGIAN_THUMBNAIL_WORKER_PATH="' + thumbnail_worker_install_path + '"'],
)
