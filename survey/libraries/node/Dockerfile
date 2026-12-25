FROM node:24-bookworm
WORKDIR /app
RUN echo '{"name":"survey","private":true,"type":"module"}' > package.json && npm install --no-audit --no-fund prisma@7.10.1 @prisma/client@7.10.1 @prisma/adapter-pg@7.10.1 pg typeorm reflect-metadata sequelize pg-hstore drizzle-orm postgres knex mysql2 nodemailer dotenv
COPY schema.prisma prisma/schema.prisma
COPY prisma.config.ts .
RUN npx prisma generate
COPY client.mjs .
ENTRYPOINT ["node", "/app/client.mjs"]
