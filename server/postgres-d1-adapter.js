// Minimal D1-compatible adapter for the Worker crypto API on PostgreSQL.
// The Worker handler remains the source of truth for HTTP and protocol behavior.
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

  const ignoreConflict = /^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+/i.test(output);
  if (ignoreConflict) {
    output = output.replace(/^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+/i, "INSERT INTO ");
    if (!/\bON\s+CONFLICT\b/i.test(output)) {
      output = output.replace(/;?\s*$/, " ON CONFLICT DO NOTHING");
    }
  }
  return output;
}

const INTEGER_FIELDS = new Set([
  "version", "protocol_version", "epoch", "current_epoch", "generation",
  "head_index", "operation_index", "created_at", "updated_at", "last_seen_at",
  "revoked_at", "approved_at", "first_registered_at", "registered_at",
  "expires_at", "claimed_at", "count", "request_count", "is_fallback",
  "key_version", "conversation_epoch"
]);

function normalizeRow(row) {
  if (!row) return row;
  return Object.fromEntries(Object.entries(row).map(([key, value]) => [
    key,
    INTEGER_FIELDS.has(key) && typeof value === "string" && /^-?\d+$/.test(value)
      ? Number(value)
      : value
  ]));
}

class PostgresD1Statement {
  constructor(owner, sql) {
    this.owner = owner;
    this.sql = sql;
    this.values = [];
  }
  bind(...values) {
    this.values = values;
    return this;
  }
  async first() {
    const result = await this.owner.executor.query(toPostgresSql(this.sql), this.values);
    return normalizeRow(result.rows[0] ?? null);
  }
  async all() {
    const result = await this.owner.executor.query(toPostgresSql(this.sql), this.values);
    return {
      success: true,
      results: result.rows.map(normalizeRow),
      meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
    };
  }
  async run() {
    const result = await this.owner.executor.query(toPostgresSql(this.sql), this.values);
    return {
      success: true,
      meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
    };
  }
}

export class PostgresD1Database {
  constructor(pool, executor = pool, inTransaction = false) {
    if (!pool || typeof pool.query !== "function" || typeof pool.connect !== "function") {
      throw new TypeError("A pg Pool-compatible object is required");
    }
    this.pool = pool;
    this.executor = executor;
    this.inTransaction = inTransaction;
  }
  prepare(sql) {
    if (typeof sql !== "string" || !sql.trim()) throw new TypeError("SQL is required");
    return new PostgresD1Statement(this, sql);
  }
  async batch(statements) {
    if (!Array.isArray(statements) || statements.length === 0) return [];
    for (const statement of statements) {
      if (!(statement instanceof PostgresD1Statement) || statement.owner !== this) {
        throw new TypeError("All batch statements must belong to this database");
      }
    }

    const execute = async (executor) => {
      const results = [];
      for (const statement of statements) {
        const result = await executor.query(toPostgresSql(statement.sql), statement.values);
        results.push({
          success: true,
          meta: { changes: result.rowCount ?? 0, rows_read: result.rowCount ?? 0 }
        });
      }
      return results;
    };

    if (this.inTransaction) return execute(this.executor);

    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const results = await execute(client);
      await client.query("COMMIT");
      return results;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  async withTransaction(callback) {
    if (this.inTransaction) return callback(this);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const transactionDb = new PostgresD1Database(this.pool, client, true);
      const result = await callback(transactionDb);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
}

export { toPostgresSql };
