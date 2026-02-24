"""
Archivo de ejemplo con funciones obsoletas (CWE-477)
Usado para probar el scanner.
"""

def procesar():
    data = {"a": 1, "b": 2}
    for k, v in data.iteritems():  # Obsoleto en Python 3
        print(k, v)

def entrada_usuario():
    valor = raw_input("Ingresa algo: ")  # Obsoleto: usar input()
    return valor

def comparar(a, b):
    return cmp(a, b)  # Obsoleto: cmp() eliminado en Python 3
