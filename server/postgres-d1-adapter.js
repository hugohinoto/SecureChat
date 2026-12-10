// Minimal D1-compatible adapter for the Worker crypto API on PostgreSQL.
// The wire protocol remains owned by worker/crypto-api.js; only persistence
// is adapted here. batch() is a single PostgreSQL transaction.
function toPostgresSql(sql) {
  let index = 0;
  let output = "";
  let quote = null;
  for (let i = 0; i < sql.length; i += 1) {
    const char = sql[i];
    if (quote) {
      output += char;
      if (char === quote && sql[i - 1] !== "\\") quote = null;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      output += char;
      continue;
    }
    if (char === "?") {
      index += 1;
      output += "$" + index;
    } else {
      output += char;
    }
  }
  // SQLite's INSERT OR IGNORE maps to PostgreSQL's conflict-safe insert.
  output = output.replace(/^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+/i, "INSERT INTO ");
  if (/^\s*INSERT\s+INTO\s+/i.test(output) && !/\bON\s+CONFLICT\b/i.test(output)) {
    output = output.replace(/;?\s*$/, " ON CONFLICT DO NOTHING");
  }
  return output;
}

const INTEGER_FIELDS = new Set([\n  "version", "protocol_version", "epoch", "current_epoch", "generation",\n  "head_index", "operation_index", "created_at", "updated_at", "last_seen_at",\n  "revoked_at", "approved_at", "first_registered_at", "registered_at",\n  "expires_at", "claimed_at", "count", "request_count", "is_fallback",\n  "key_version", "conversation_epoch"\n]);\n\nfunction normalizeRow(row) {\n  if (!row) return row;\n  return Object.fromEntries(Object.entries(row).map(([key, value]) => [\n    key, INTEGER_FIELDS.has(key) && typeof value === "string" && /^-?\\d+$/.test(value)\n      ? Number(value)\n      : value\n  ]));\n}\n\nclass PostgresD1Statement {
  constructor(pool, sql) {
    this.pool = pool;
    this.sql = sql;
    this.values = [];
  }
  bind(...values) {
    this.values = values;
    return this;
  }
  async first() {
    const result = await this.pool.query(toPostgresSql(this.sql), this.values);
    return normalizeRow(result.rows[0] ?? null);
  }
  async all() {
    const result = await this.pool.query(toPostgresSql(this.sql), this.values);
    return {
      success: true,
      results: result.rows.map(normalizeRow),
      meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
    };
  }
  async run() {
    const result = await this.pool.query(toPostgresSql(this.sql), this.values);
    return {
      success: true,
      meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
    };
  }
}

export class PostgresD1Database {
  constructor(pool) {
    if (!pool || typeof pool.query !== "function" || typeof pool.connect !== "function") {
      throw new TypeError("A pg Pool-compatible object is required");
    }
    this.pool = pool;
  }
  prepare(sql) {
    if (typeof sql !== "string" || !sql.trim()) throw new TypeError("SQL is required");
    return new PostgresD1Statement(this.pool, sql);
  }
  async batch(statements) {
    if (!Array.isArray(statements) || statements.length === 0) return [];
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const results = [];
      for (const statement of statements) {
        if (!(statement instanceof PostgresD1Statement) || statement.pool !== this.pool) {
          throw new TypeError("All batch statements must belong to this database");
        }
        const result = await client.query(toPostgresSql(statement.sql), statement.values);
        results.push({
          success: true,
          meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
        });
      }
      await client.query("COMMIT");
      return results;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
}

export { toPostgresSql };
