// Node libraries with the settings that their guides show. node client.mjs CASE PORT
import { execFileSync } from 'node:child_process'

const [name, portText] = process.argv.slice(2)
const port = Number(portText)
const host = 'server.test'
const password = process.env.PASSWORD
const url = `postgresql://app:${password}@${host}:${port}/db`

const prismaCli = (settings) =>
  execFileSync('npx', ['prisma', 'db', 'pull', '--print'], {
    env: { ...process.env, DATABASE_URL: url + settings },
    stdio: 'pipe',
  })

const drizzle = async (settings) => {
  const { drizzle } = await import('drizzle-orm/postgres-js')
  await drizzle(url + settings).execute('select 1')
}

const knexMysql = async (ssl) => {
  const { default: knex } = await import('knex')
  const connection = { host, port, user: 'app', password, database: 'db', ssl }
  await knex({ client: 'mysql2', connection }).raw('select 1')
}

const nodemailer = async (settings) => {
  const { default: mailer } = await import('nodemailer')
  const transport = mailer.createTransport({
    host,
    port,
    secure: false,
    auth: { user: 'app', pass: password },
    ...settings,
  })
  await transport.sendMail({ from: 'a@server.test', to: 'b@server.test', text: 'x' })
}

const nodePg = async (settings) => {
  const { default: pg } = await import('pg')
  await new pg.Client(url + settings).connect()
}

const prismaClient = async (settings) => {
  const { PrismaClient } = await import('./generated/client.ts')
  const { PrismaPg } = await import('@prisma/adapter-pg')
  const adapter = new PrismaPg({ connectionString: url + settings })
  await new PrismaClient({ adapter }).$queryRaw`select 1`
}

const cases = {
  'prisma-client-pg-require': () => prismaClient('?sslmode=require'),
  'prisma-client-pg-libpq': () => prismaClient('?sslmode=require&uselibpqcompat=true'),
  'prisma-client-pg-fixed': () => prismaClient('?sslmode=verify-full'),
  'prisma-cli-pg-require': () => prismaCli('?sslmode=require'),
  'prisma-cli-pg-fixed': () => prismaCli(`?sslmode=require&sslaccept=strict&sslcert=${process.env.AUTHORITY}`),
  'typeorm-pg-ssl-true': async () => {
    const { DataSource } = await import('typeorm')
    await new DataSource({ type: 'postgres', url, ssl: true }).initialize()
  },
  'sequelize-pg-require': async () => {
    const { Sequelize } = await import('sequelize')
    await new Sequelize(url + '?sslmode=require', { logging: false }).authenticate()
  },
  'node-pg-require': () => nodePg('?sslmode=require'),
  'node-pg-require-libpq': () => nodePg('?sslmode=require&uselibpqcompat=true'),
  'node-pg-fixed': () => nodePg('?sslmode=verify-full'),
  'drizzle-postgresjs-require': () => drizzle('?sslmode=require'),
  'drizzle-postgresjs-fixed': () => drizzle('?sslmode=verify-full'),
  'knex-mysql2-ssl': () => knexMysql({}),
  'knex-mysql2-fixed': () => knexMysql({ verifyIdentity: true }),
  'nodemailer-default': () => nodemailer({}),
  'nodemailer-fixed': () => nodemailer({ requireTLS: true }),
}

setTimeout(() => process.exit(3), 25000).unref()
try {
  await cases[name]()
} catch (error) {
  console.log(String(error.stderr || error.cause?.message || error.message || error).slice(-300))
}
process.exit(0)
