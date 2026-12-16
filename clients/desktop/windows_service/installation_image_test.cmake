if(NOT DEFINED TEST_EXE OR NOT DEFINED IMAGE OR NOT EXISTS "${TEST_EXE}" OR NOT EXISTS "${IMAGE}")
  message(FATAL_ERROR "Explicit built test and owner image required")
endif()
# Independent oracle: CMake hashes the built file; product uses a retained
# original native HANDLE and CryptHashCertificate2 on independently read bytes.
file(SHA256 "${IMAGE}" expected_digest)
execute_process(COMMAND "${TEST_EXE}" "${IMAGE}" "${expected_digest}"
  RESULT_VARIABLE result
  OUTPUT_VARIABLE output
  ERROR_VARIABLE error
  TIMEOUT 25)
message("${output}")
if(NOT result STREQUAL "0" OR NOT error STREQUAL "")
  message(FATAL_ERROR "Installation image fixture failed (${result}): ${error}")
endif()
