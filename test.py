from Crypto.Cipher import DES, DES3, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import sys


#  CIFRADO SIMÉTRICO (DES, 3DES, AES)


# --- 1. CONSTANTES (TAMAÑOS DE CLAVE E IV) ---
TAMANOS_CLAVE = {
    'DES': 8,       # 64 bits (56 efectivos)
    '3DES': 24,     # 3 x 56 bits = 168 bits
    'AES-256': 32   # 256 bits
}

TAMANOS_IV = {
    'DES': 8,
    '3DES': 8,
    'AES-256': 16
}


#  2. FUNCIÓN DE SOLICITUD DE DATOS 
def solicitar_datos_cifrado():
    """
    Solicita al usuario la clave, el IV y el texto a cifrar.
    """
    print("\n=== [PUNTO 2.2] Solicitud de datos ===")
    key_input = input("Ingrese la CLAVE (Key): ")
    iv_input = input("Ingrese el VECTOR DE INICIALIZACIÓN (IV): ")
    texto_claro = input("Ingrese el TEXTO a cifrar: ")

    return {
        'key': key_input.encode('utf-8'),
        'iv': iv_input.encode('utf-8'),
        'texto_claro': texto_claro.encode('utf-8')
    }


# 3. FUNCIÓN DE AJUSTE DE CLAVE 
def ajustar_clave(key_bytes, algoritmo):
    """
    Ajusta la clave al tamaño requerido (rellena o trunca según sea necesario).
    """
    tamano_requerido = TAMANOS_CLAVE.get(algoritmo)
    if tamano_requerido is None:
        raise ValueError(f"Algoritmo '{algoritmo}' no reconocido.")

    longitud_actual = len(key_bytes)

    if longitud_actual < tamano_requerido:
        bytes_faltantes = tamano_requerido - longitud_actual
        relleno = get_random_bytes(bytes_faltantes)
        clave_ajustada = key_bytes + relleno
        print(f"[{algoritmo}] Clave demasiado corta -> Rellenada con {bytes_faltantes} bytes aleatorios.")
    elif longitud_actual > tamano_requerido:
        clave_ajustada = key_bytes[:tamano_requerido]
        print(f"[{algoritmo}] Clave demasiado larga -> Truncada a {tamano_requerido} bytes.")
    else:
        clave_ajustada = key_bytes
        print(f"[{algoritmo}] Clave válida ({longitud_actual} bytes).")

    print(f"--> Clave final (Hex): {clave_ajustada.hex()}")
    return clave_ajustada


#  4. FUNCIÓN DE CIFRADO/DESCIFRADO 
def procesar_cifrado_descifrado(algoritmo, clave_ajustada, iv_bytes, texto_claro_bytes):
    """
    Aplica cifrado y descifrado en modo CBC para el algoritmo indicado.
    """
    print(f"\n===== Procesando {algoritmo} (Modo CBC) =====")

    # Ajuste del IV
    tamano_iv = TAMANOS_IV[algoritmo]
    if len(iv_bytes) < tamano_iv:
        iv_ajustado = iv_bytes + b'\x00' * (tamano_iv - len(iv_bytes))
    else:
        iv_ajustado = iv_bytes[:tamano_iv]
    print(f"IV usado (Hex): {iv_ajustado.hex()}")

    # Inicialización del cifrador
    try:
        if algoritmo == 'DES':
            Cipher = DES.new(clave_ajustada, DES.MODE_CBC, iv=iv_ajustado)
        elif algoritmo == '3DES':
            try:
                Cipher = DES3.new(clave_ajustada, DES3.MODE_CBC, iv=iv_ajustado)
            except ValueError:
                # En caso de clave inválida, genera una nueva válida
                print("Clave 3DES inválida. Se genera una nueva clave aleatoria válida.")
                clave_ajustada = DES3.adjust_key_parity(get_random_bytes(24))
                Cipher = DES3.new(clave_ajustada, DES3.MODE_CBC, iv=iv_ajustado)
        elif algoritmo == 'AES-256':
            Cipher = AES.new(clave_ajustada, AES.MODE_CBC, iv=iv_ajustado)
        else:
            sys.exit("Error: Algoritmo no soportado.")
    except Exception as e:
        print(f"Error al crear el cifrador para {algoritmo}: {e}")
        return None, None

    # Cifrado
    texto_con_padding = pad(texto_claro_bytes, Cipher.block_size)
    texto_cifrado = Cipher.encrypt(texto_con_padding)
    print(f"Texto Cifrado (Hex): {texto_cifrado.hex()}")

    # Descifrado
    if algoritmo == 'DES':
        Decipher = DES.new(clave_ajustada, DES.MODE_CBC, iv=iv_ajustado)
    elif algoritmo == '3DES':
        Decipher = DES3.new(clave_ajustada, DES3.MODE_CBC, iv=iv_ajustado)
    elif algoritmo == 'AES-256':
        Decipher = AES.new(clave_ajustada, AES.MODE_CBC, iv=iv_ajustado)

    texto_descifrado_con_padding = Decipher.decrypt(texto_cifrado)
    texto_descifrado = unpad(texto_descifrado_con_padding, Cipher.block_size)

    print(f"Texto Descifrado: {texto_descifrado.decode('utf-8')}")
    if texto_descifrado == texto_claro_bytes:
        print("✅ Verificación: El texto descifrado coincide con el original.")
    else:
        print("❌ Error: El texto descifrado NO coincide con el original.")

    return texto_cifrado, texto_descifrado


# 5. BLOQUE PRINCIPAL 
if __name__ == "__main__":
    print("===============================================")
    print("       LAB 4 - CIFRADO SIMÉTRICO (CBC)")
    print("===============================================")

    # 1. Solicitud de datos
    datos_usuario = solicitar_datos_cifrado()
    clave_original = datos_usuario['key']
    iv_usuario = datos_usuario['iv']
    texto_claro_usuario = datos_usuario['texto_claro']

    # 2. Ajuste de claves
    print("\n=== [PUNTO 2.3] Ajuste de claves ===")
    claves_ajustadas = {
        'DES': ajustar_clave(clave_original, 'DES'),
        '3DES': ajustar_clave(clave_original, '3DES'),
        'AES-256': ajustar_clave(clave_original, 'AES-256')
    }

    # 3. Cifrado y descifrado para cada algoritmo
    print("\n=== [PUNTO 2.4] Cifrado/Descifrado ===")
    resultados = {}

    for alg in ['DES', '3DES', 'AES-256']:
        cifrado, descifrado = procesar_cifrado_descifrado(alg, claves_ajustadas[alg], iv_usuario, texto_claro_usuario)
        resultados[alg] = {
            'cifrado_hex': cifrado.hex() if cifrado else None,
            'descifrado': descifrado.decode('utf-8') if descifrado else None
        }

    print("\n================= FIN DEL PROCESO ====================")
    print("Resultados finales:\n")
    for alg, res in resultados.items():
        print(f"{alg}:")
        print(f"  → Cifrado (hex): {res['cifrado_hex']}")
        print(f"  → Descifrado: {res['descifrado']}")
        print("-------------------------------------------------------")
