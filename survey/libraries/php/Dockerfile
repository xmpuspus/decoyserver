FROM composer:latest
RUN apk add --no-cache postgresql-dev && docker-php-ext-install pdo_pgsql pdo_mysql mysqli
RUN composer create-project --quiet --no-interaction laravel/laravel /app
COPY client.php /app/client.php
WORKDIR /app
ENTRYPOINT ["php", "/app/client.php"]
