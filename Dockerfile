FROM php:7.4-apache

ENV http_proxy=http://host.docker.internal:7897
ENV https_proxy=http://host.docker.internal:7897

RUN apt-get update && apt-get install -y \
    libsqlite3-dev \
    libpng-dev \
    libjpeg-dev \
    libfreetype6-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install gd pdo_sqlite pdo_mysql mysqli \
    && a2enmod rewrite \
    && rm -rf /var/lib/apt/lists/*

ENV http_proxy=
ENV https_proxy=

RUN echo '<Directory /var/www/html>\n\
    AllowOverride All\n\
    Require all granted\n\
</Directory>' > /etc/apache2/conf-available/pbootcms.conf \
    && a2enconf pbootcms

COPY . /var/www/html/

RUN mkdir -p /var/www/html/runtime /var/www/html/static/upload \
    && chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html \
    && chmod -R 777 /var/www/html/data \
    && chmod -R 777 /var/www/html/runtime \
    && chmod -R 777 /var/www/html/static

EXPOSE 80
