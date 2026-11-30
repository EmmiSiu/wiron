# Imagen de desarrollo/integración de WIRON sobre Kali.
#
# Sirve para: ejecutar la suite de tests, lint y tipos, y smoke-tests de la CLI
# sin hardware WiFi (la validación de radio real se hace en Kali nativo con un
# adaptador capaz de modo monitor).
#
# Build:  docker build -t wiron:dev .
# Tests:  docker run --rm wiron:dev           # ejecuta pytest por defecto
# Shell:  docker run --rm -it wiron:dev bash
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PYTHONUNBUFFERED=1

# Dependencias mínimas para test + smoke (no toda la suite 802.11, que es pesada
# y no aporta en un contenedor sin radio).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv \
        iw iproute2 pciutils usbutils aircrack-ng \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/wiron
COPY . /opt/wiron

RUN pip install --no-cache-dir -e ".[dev]"

# Por defecto corre la suite de tests; útil en CI.
CMD ["pytest", "-q"]
