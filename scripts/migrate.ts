import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';

async function main() {
  const databaseUrl = process.env['DATABASE_ADMIN_URL'] || process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_ADMIN_URL or DATABASE_URL must be set to run migrations.');
  }

  const pool = new Pool({ connectionString: databaseUrl });
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename text PRIMARY KEY,
        applied_at timestamptz NOT NULL DEFAULT now()
      )
    `);

    const migrationsDir = path.resolve(__dirname, '../drizzle/migrations');
    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    for (const file of files) {
      const existing = await pool.query('SELECT 1 FROM schema_migrations WHERE filename = $1', [file]);
      if (existing.rowCount && existing.rowCount > 0) {
        console.log(`Migration ${file} already applied (skipping)`);
        continue;
      }
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      await pool.query('BEGIN');
      await pool.query(sql);
      await pool.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [file]);
      await pool.query('COMMIT');
      console.log(`Applied migration ${file}`);
    }
  } catch (err) {
    await pool.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    await pool.end();
  }
}

void main();
