platform_sources = files(
  'AllocatorThresholds.cpp',
  'ElfProbe.cpp',
  'FileMetadataSupport.cpp',
  'HardeningSelfCheck.cpp',
  'LandlockHardening.cpp',
  'LandlockHardeningOps.cpp',
  'RuntimeHardening.cpp',
  'SeccompHardening.cpp',
  'SignalHardening.cpp',
)

platform_lib = static_library(
  'merovingian-platform',
  platform_sources,
  include_directories: inc,
)
