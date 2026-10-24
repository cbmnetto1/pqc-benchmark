# Gera git_version.h com o commit do código (executado a cada build).
# Entradas: GIT_EXECUTABLE, SRC_DIR, OUT
# O arquivo só é reescrito se o conteúdo mudar, para não forçar recompilação.

set(commit "desconhecido")
set(dirty "desconhecido")

if(GIT_EXECUTABLE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
        WORKING_DIRECTORY "${SRC_DIR}"
        OUTPUT_VARIABLE out
        RESULT_VARIABLE rc
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(rc EQUAL 0)
        set(commit "${out}")
    endif()

    # Arquivos versionados com alterações não commitadas
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" status --porcelain --untracked-files=no
        WORKING_DIRECTORY "${SRC_DIR}"
        OUTPUT_VARIABLE out
        RESULT_VARIABLE rc
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(rc EQUAL 0)
        if(out STREQUAL "")
            set(dirty "no")
        else()
            set(dirty "yes")
        endif()
    endif()
endif()

set(content "#define GIT_COMMIT \"${commit}\"\n#define GIT_DIRTY \"${dirty}\"\n")

set(old "")
if(EXISTS "${OUT}")
    file(READ "${OUT}" old)
endif()
if(NOT old STREQUAL content)
    file(WRITE "${OUT}" "${content}")
endif()
