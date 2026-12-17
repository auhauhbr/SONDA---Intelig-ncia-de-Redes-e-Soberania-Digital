# Exercise the actual application resolver against a private installation tree.
string(RANDOM LENGTH 12 suffix)
set(prefix "${CMAKE_CURRENT_BINARY_DIR}/layout-${suffix}")
set(bin "${prefix}/${BIN_DIR}")
set(expected "${prefix}/${EXEC_DIR}/sonda/sonda-capture")
file(MAKE_DIRECTORY "${bin}" "${prefix}/${EXEC_DIR}/sonda")
file(COPY "${GUI}" "${HELPER}" DESTINATION "${bin}")
execute_process(COMMAND "${bin}/sonda" --verificar-auxiliar
    OUTPUT_VARIABLE absent OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE missing)
file(COPY "${HELPER}" DESTINATION "${prefix}/${EXEC_DIR}/sonda")
execute_process(COMMAND "${bin}/sonda" --verificar-auxiliar
    OUTPUT_VARIABLE found OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE result)
file(REMOVE_RECURSE "${prefix}")
if(NOT missing EQUAL 1 OR NOT absent STREQUAL expected OR NOT result EQUAL 0 OR NOT found STREQUAL expected)
    message(FATAL_ERROR "Falha na resolução do auxiliar em ${expected}")
endif()
