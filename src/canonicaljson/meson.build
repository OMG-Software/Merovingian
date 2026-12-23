canonicaljson_sources = files(
  'LibraryVersions.cpp',
  'ObjectMember.cpp',
  'ParseMemory.cpp',
  'ParseResult.cpp',
  'Parser.cpp',
  'SerializedArrayWriter.cpp',
  'SerializedJson.cpp',
  'Serializer.cpp',
  'Signable.cpp',
  'Value.cpp',
  'yyjson_adapter.c',
)

canonicaljson_lib = static_library(
  'merovingian-canonicaljson',
  canonicaljson_sources,
  include_directories: inc,
  dependencies: [yyjson_dep],
  link_with: [core_lib],
)
