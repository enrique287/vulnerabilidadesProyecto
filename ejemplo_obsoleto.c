/*
 * Archivo de ejemplo con funciones obsoletas (CWE-477)
 * Usado para probar el scanner.
 */

#include <stdio.h>
#include <string.h>

void copiar_string(char *dest, const char *src) {
    strcpy(dest, src);  /* Obsoleto: usar strncpy o strlcpy */
}

void leer_entrada(char *buf) {
    gets(buf);  /* CRÍTICO: gets() - buffer overflow */
}

void formatear(char *buf, const char *fmt) {
    sprintf(buf, fmt, "test");  /* Obsoleto: usar snprintf */
}
