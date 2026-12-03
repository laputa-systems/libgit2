cmake_minimum_required(VERSION 3.10)

function(check_function_exists name result)
	set(${result} FALSE PARENT_SCOPE)
endfunction()

set(ICONV_INCLUDE_DIR "/sdk/usr/include" CACHE PATH "" FORCE)
set(APPLE TRUE)
set(CMAKE_C_IMPLICIT_LINK_DIRECTORIES "/Example/MacOSX.sdk/usr/lib")
set(iconv_lib "/Example/MacOSX.sdk/usr/lib/libiconv.tbd" CACHE FILEPATH "" FORCE)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/FindIntlIconv.cmake")
if(NOT ICONV_LIBRARIES STREQUAL iconv_lib OR NOT ICONV_PC_LIBRARIES STREQUAL "-liconv")
	message(FATAL_ERROR "SDK iconv: build='${ICONV_LIBRARIES}' pkg-config='${ICONV_PC_LIBRARIES}'")
endif()

set(iconv_lib "/custom/lib/libiconv.dylib" CACHE FILEPATH "" FORCE)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/FindIntlIconv.cmake")
if(NOT ICONV_LIBRARIES STREQUAL iconv_lib OR
   NOT ICONV_PC_LIBRARIES STREQUAL "-L/custom/lib -liconv")
	message(FATAL_ERROR "Custom iconv: build='${ICONV_LIBRARIES}' pkg-config='${ICONV_PC_LIBRARIES}'")
endif()

set(APPLE FALSE)
set(iconv_lib "/Example/MacOSX.sdk/usr/lib/libiconv.tbd" CACHE FILEPATH "" FORCE)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/FindIntlIconv.cmake")
if(NOT ICONV_PC_LIBRARIES STREQUAL "-L/Example/MacOSX.sdk/usr/lib -liconv")
	message(FATAL_ERROR "Non-Darwin iconv: pkg-config='${ICONV_PC_LIBRARIES}'")
endif()
