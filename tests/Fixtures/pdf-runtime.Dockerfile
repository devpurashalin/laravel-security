FROM php:8.5-cli
COPY build-qpdf.py /tmp/build-qpdf.py
RUN apt-get update \
    && apt-get install --no-install-recommends -y python3 cmake git g++ libjpeg-dev zlib1g-dev \
    && python3 /tmp/build-qpdf.py --prefix /opt/shield-qpdf --work /tmp/shield-qpdf-build --jobs 1 \
    && ln -s /opt/shield-qpdf/bin/qpdf /usr/local/bin/qpdf \
    && docker-php-ext-install pcntl \
    && rm -rf /var/lib/apt/lists/*
