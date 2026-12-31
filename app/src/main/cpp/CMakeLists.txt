cmake_minimum_required(VERSION 3.22.1)

project(zapret_native C)

# ZapretTV: byedpi engine (from ByeByeDPI, MIT) + JNI wrappers.
# The shared library is still called "zapret" so the Kotlin side stays unchanged.
# tpws sources from zapret v72.13 remain in ./tpws for reference, but are not built.
file(GLOB BYE_DPI_SRC CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/byedpi/*.c)
list(REMOVE_ITEM BYE_DPI_SRC ${CMAKE_CURRENT_SOURCE_DIR}/byedpi/win_service.c)

add_library(zapret SHARED ${BYE_DPI_SRC} byedpi-jni.c hev-jni.c)
target_include_directories(zapret PRIVATE byedpi)

target_compile_options(zapret PRIVATE -std=c99 -O2 -Wall -Wno-unused -Wextra -Wno-unused-parameter -pedantic)
target_compile_definitions(zapret PRIVATE ANDROID_APP)

target_link_libraries(zapret PRIVATE android log dl)
target_link_options(zapret PRIVATE "-Wl,--wrap=daemon")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,max-page-size=16384")
