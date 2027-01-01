cmake_minimum_required(VERSION 3.20)
project(omnibuf_duckdb VERSION 0.1.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(EXTENSION_NAME "omnibuf")
set(EXTENSION_VERSION "v${PROJECT_VERSION}" CACHE STRING "Extension version stamped in metadata footer")
set(DUCKDB_CAPI_VERSION "v1.2.0" CACHE STRING "DuckDB C Extension API version")
set(OMNIBUF_CPP_TAG "v0.1.12" CACHE STRING "omnibuf-cpp git tag for FetchContent fallback")
set(OMNIBUF_CPP_INCLUDE_DIR "" CACHE PATH "Optional explicit path to omnibuf-cpp/include")

# Auto-detect DuckDB platform identifier unless overridden
if(NOT DEFINED DUCKDB_PLATFORM OR DUCKDB_PLATFORM STREQUAL "")
  if(APPLE)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
      set(DUCKDB_PLATFORM "osx_arm64")
    else()
      set(DUCKDB_PLATFORM "osx_amd64")
    endif()
  elseif(WIN32)
    set(DUCKDB_PLATFORM "windows_amd64")
  elseif(UNIX)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
      set(DUCKDB_PLATFORM "linux_arm64")
    else()
      set(DUCKDB_PLATFORM "linux_amd64")
    endif()
  else()
    message(FATAL_ERROR "Unable to auto-detect DUCKDB_PLATFORM; pass -DDUCKDB_PLATFORM=<platform>")
  endif()
endif()
set(DUCKDB_PLATFORM "${DUCKDB_PLATFORM}" CACHE STRING "DuckDB target platform tag")

# Locate header-only omnibuf-cpp (sibling checkout first, FetchContent fallback for standalone builds)
if(OMNIBUF_CPP_INCLUDE_DIR AND EXISTS "${OMNIBUF_CPP_INCLUDE_DIR}/omnibuf/omnibuf.hpp")
  set(_omnibuf_inc "${OMNIBUF_CPP_INCLUDE_DIR}")
  message(STATUS "Using explicit omnibuf-cpp headers: ${_omnibuf_inc}")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../omnibuf-cpp/include/omnibuf/omnibuf.hpp")
  get_filename_component(_omnibuf_inc "${CMAKE_CURRENT_SOURCE_DIR}/../omnibuf-cpp/include" ABSOLUTE)
  message(STATUS "Using local sibling omnibuf-cpp headers: ${_omnibuf_inc}")
else()
  include(FetchContent)
  FetchContent_Declare(
    omnibuf_cpp
    GIT_REPOSITORY https://github.com/omnibuf/omnibuf-cpp.git
    GIT_TAG "${OMNIBUF_CPP_TAG}"
    GIT_SHALLOW TRUE
  )
  FetchContent_GetProperties(omnibuf_cpp)
  if(NOT omnibuf_cpp_POPULATED)
    FetchContent_Populate(omnibuf_cpp)
  endif()
  set(_omnibuf_inc "${omnibuf_cpp_SOURCE_DIR}/include")
  message(STATUS "Fetched omnibuf-cpp (${OMNIBUF_CPP_TAG}) headers: ${_omnibuf_inc}")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

add_library(omnibuf_raw SHARED src/omnibuf_extension.cpp)
set_target_properties(omnibuf_raw PROPERTIES
  PREFIX ""
  OUTPUT_NAME "${EXTENSION_NAME}"
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(omnibuf_raw PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/duckdb"
  "${_omnibuf_inc}"
)

if(MSVC)
  target_compile_options(omnibuf_raw PRIVATE /W4 /O2)
else()
  target_compile_options(omnibuf_raw PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    $<$<CONFIG:Release>:-O3 -DNDEBUG>
  )
endif()

set(EXTENSION_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${EXTENSION_NAME}.duckdb_extension")

add_custom_command(
  TARGET omnibuf_raw POST_BUILD
  COMMAND "${Python3_EXECUTABLE}"
          "${CMAKE_CURRENT_SOURCE_DIR}/scripts/append_extension_metadata.py"
          --library-file "$<TARGET_FILE:omnibuf_raw>"
          --extension-name "${EXTENSION_NAME}"
          --out-file "${EXTENSION_OUTPUT}"
          --duckdb-platform "${DUCKDB_PLATFORM}"
          --duckdb-version "${DUCKDB_CAPI_VERSION}"
          --extension-version "${EXTENSION_VERSION}"
          --abi-type "C_STRUCT"
  COMMENT "Stamping DuckDB C_STRUCT metadata footer -> ${EXTENSION_OUTPUT}"
  VERBATIM
)
