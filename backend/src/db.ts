
import pg from "pg";

const { Pool } = pg;

export const db = new Pool({
  host: "localhost",
  port: 5433,
  user: "loganalyzer",
  password: "localdev",
  database: "loganalyzer",
});
