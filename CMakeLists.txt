cmake_minimum_required(VERSION 3.16)
if(POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
    set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "Embedded")
endif()
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
project(winproxychains C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /D_CRT_SECURE_NO_WARNINGS /DWIN32_LEAN_AND_MEAN)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin")

set(COMMON_SOURCES
    src/common/log.c
    src/common/config.c
    src/common/inject.c
)

add_executable(vibedchains
    src/launcher/main.c
    ${COMMON_SOURCES}
)
target_include_directories(vibedchains PRIVATE src)
target_link_libraries(vibedchains PRIVATE ws2_32)

add_library(vibedchains_hook SHARED
    src/hook/dllmain.c
    src/hook/iat_hook.c
    src/hook/fake_dns.c
    src/hook/proxy_proto.c
    src/hook/chain.c
    src/hook/hooks.c
    ${COMMON_SOURCES}
)
target_include_directories(vibedchains_hook PRIVATE src)
target_link_libraries(vibedchains_hook PRIVATE ws2_32)

add_executable(test_client
    tests/test_client.c
)
target_link_libraries(test_client PRIVATE ws2_32)

add_executable(test_suite
    tests/test_suite.c
)
target_link_libraries(test_suite PRIVATE ws2_32)
