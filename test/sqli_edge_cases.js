/**
 * ZeroFlaw SQLi Analyzer - Comprehensive Edge Case Test Fixture
 * Contains:
 * 1. Direct Vulnerabilities (String concat, template literals, formatters)
 * 2. Taint Propagation & Control Flow Edge Cases
 * 3. ORM / Query Builder Raw Bypasses (Sequelize, Knex, TypeORM, Prisma)
 * 4. Second-Order & Dynamic Identifier Injections
 * 5. Safe Controls (False-Positive Traps - MUST NOT FLAG)
 */

const express = require('express');
const mysql = require('mysql2');
const { Pool } = require('pg');
const { Sequelize, QueryTypes } = require('sequelize');
const knex = require('knex')({ client: 'pg' });
const util = require('util');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'root', database: 'test' });
const pgPool = new Pool();
const sequelize = new Sequelize('postgres://user:pass@localhost:5432/db');

// ============================================================================
// SECTION 1: BASIC & INTERMEDIATE DIRECT INJECTIONS (SHOULD FLAG)
// ============================================================================

// CASE 1.1: Classic string concatenation (+)
app.get('/vuln/concat', (req, res) => {
  const userId = req.query.id;
  const query = "SELECT * FROM users WHERE id = '" + userId + "'";
  db.query(query, (err, results) => res.json(results));
});

// CASE 1.2: ES6 Template literal interpolation
app.get('/vuln/template', async (req, res) => {
  const email = req.body.email;
  const results = await pgPool.query(`SELECT id, role FROM accounts WHERE email = '${email}'`);
  res.json(results.rows);
});

// CASE 1.3: Compound assignment (+=) across multiple lines
app.get('/vuln/compound-assign', (req, res) => {
  const status = req.query.status;
  let sql = "SELECT * FROM orders WHERE 1=1 ";
  sql += "AND status = '" + status + "' ";
  sql += "ORDER BY created_at DESC";
  db.query(sql);
});

// CASE 1.4: Array.join() and String.concat() methods
app.get('/vuln/string-methods', (req, res) => {
  const role = req.params.role;
  const q1 = ["SELECT * FROM users WHERE role = '", role, "'"].join('');
  const q2 = "DELETE FROM sessions WHERE token = '".concat(req.headers['authorization'], "'");
  db.query(q1);
  db.query(q2);
});

// CASE 1.5: Node util.format() / sprintf-style formatting
app.get('/vuln/util-format', (req, res) => {
  const username = req.query.user;
  const query = util.format("SELECT * FROM users WHERE username = '%s'", username);
  db.query(query);
});

// ============================================================================
// SECTION 2: TAINT PROPAGATION & AST TRAVERSAL EDGE CASES (SHOULD FLAG)
// ============================================================================

// CASE 2.1: Object destructuring and aliasing
app.post('/vuln/destructuring', (req, res) => {
  const { profile: { bio: userBio } } = req.body;
  const sql = `UPDATE profiles SET bio = '${userBio}'`;
  pgPool.query(sql);
});

// CASE 2.2: Ternary / Conditional reassignment
app.get('/vuln/ternary', (req, res) => {
  const filter = req.query.filter ? req.query.filter : 'default';
  const query = `SELECT * FROM logs WHERE message LIKE '%${filter}%'`;
  db.query(query);
});

// CASE 2.3: Helper function returning tainted SQL
function buildSearchQuery(term) {
  return "SELECT * FROM products WHERE title LIKE '%" + term + "%'";
}

app.get('/vuln/interprocedural', (req, res) => {
  const rawQuery = buildSearchQuery(req.query.q);
  db.query(rawQuery);
});

// CASE 2.4: Dynamic SQL Identifiers (ORDER BY / Table / Column names)
// Note: Parameterized queries don't work for identifiers, so devs often interpolate them unsafely.
app.get('/vuln/dynamic-identifier', (req, res) => {
  const sortBy = req.query.sort;     // e.g., "id; DROP TABLE users--"
  const sortDir = req.query.dir;     // e.g., "ASC"
  const tableName = req.query.table;
  const sql = `SELECT * FROM ${tableName} ORDER BY ${sortBy} ${sortDir}`;
  pgPool.query(sql);
});

// CASE 2.5: IN clause dynamic expansion
app.post('/vuln/in-clause', (req, res) => {
  const ids = req.body.ids; // e.g., [1, 2, "3) OR (1=1"]
  const sql = `SELECT * FROM items WHERE id IN (${ids.join(',')})`;
  db.query(sql);
});

// ============================================================================
// SECTION 3: ORM & QUERY BUILDER RAW BYPASSES (SHOULD FLAG)
// ============================================================================

// CASE 3.1: Sequelize raw query with template literal
app.get('/vuln/sequelize-raw', async (req, res) => {
  const dept = req.query.dept;
  await sequelize.query(`SELECT * FROM employees WHERE department = '${dept}'`, {
    type: QueryTypes.SELECT
  });
});

// CASE 3.2: Knex.js .raw() and .whereRaw()
app.get('/vuln/knex-raw', async (req, res) => {
  const minPrice = req.query.min;
  await knex('products').whereRaw(`price > ${minPrice}`);
  await knex.raw("SELECT * FROM users WHERE id = " + req.query.id);
});

// CASE 3.3: Prisma $queryRawUnsafe / $executeRawUnsafe
app.get('/vuln/prisma-unsafe', async (req, res, prisma) => {
  const userInput = req.query.name;
  await prisma.$queryRawUnsafe(`SELECT * FROM User WHERE name = '${userInput}'`);
});

// ============================================================================
// SECTION 4: COMMENTED OUT & OBFUSCATED PATTERNS (EDGE CASES)
// ============================================================================

// CASE 4.1: Commented-out vulnerable code (MUST NOT FLAG if parser ignores comments)
/*
const deadCodeQuery = "SELECT * FROM users WHERE id = " + req.query.id;
db.query(deadCodeQuery);
*/

// CASE 4.2: SQL keywords in lowercase or mixed case with leading/trailing whitespace
app.get('/vuln/lowercase-sql', (req, res) => {
  const id = req.query.id;
  const q = `   sElEcT id, email FrOm users WhErE id = ${id}   `;
  db.query(q);
});

// CASE 4.3: Non-SQL string concatenation containing SQL-like words (FALSE POSITIVE TRAP)
app.get('/safe/ui-message', (req, res) => {
  const userName = req.query.name;
  // Looks like SQL keywords ("SELECT", "FROM"), but it's just a UI string, not passed to a DB sink!
  const bannerText = `Please SELECT an item FROM the list, ${userName}`;
  res.send(bannerText);
});

// ============================================================================
// SECTION 5: SAFE PARAMETERIZED QUERIES (FALSE-POSITIVE TRAPS - MUST NOT FLAG)
// ============================================================================

// CASE 5.1: MySQL2 standard '?' placeholders
app.get('/safe/mysql-placeholder', (req, res) => {
  const userId = req.query.id;
  const sql = "SELECT * FROM users WHERE id = ? AND status = ?";
  db.query(sql, [userId, 'active'], (err, rows) => res.json(rows));
});

// CASE 5.2: PostgreSQL '$1, $2' numbered parameters
app.get('/safe/pg-placeholder', async (req, res) => {
  const { email, role } = req.body;
  const query = `SELECT * FROM users WHERE email = $1 AND role = $2`;
  await pgPool.query(query, [email, role]);
});

// CASE 5.3: Sequelize named replacements
app.get('/safe/sequelize-replacements', async (req, res) => {
  await sequelize.query('SELECT * FROM users WHERE status = :status', {
    replacements: { status: req.query.status },
    type: QueryTypes.SELECT
  });
});

// CASE 5.4: Prisma Tagged Template Literal ($queryRaw`...` is automatically parameterized!)
app.get('/safe/prisma-tagged', async (req, res, prisma) => {
  const email = req.query.email;
  // Tagged templates in Prisma pass variables as bound parameters, NOT string interpolation!
  await prisma.$queryRaw`SELECT * FROM User WHERE email = ${email}`;
});

// CASE 5.5: Hardcoded static template literal (No variables interpolated)
app.get('/safe/static-template', (req, res) => {
  const sql = `SELECT id, created_at FROM audit_logs WHERE archived = false`;
  db.query(sql);
});

// CASE 5.6: Whitelisted / Allow-listed dynamic identifier
app.get('/safe/allowlist-sort', (req, res) => {
  const allowedColumns = { name: 'full_name', date: 'created_at' };
  const safeColumn = allowedColumns[req.query.sort] || 'id';
  const sql = `SELECT * FROM users ORDER BY ${safeColumn} ASC`;
  db.query(sql);
});
