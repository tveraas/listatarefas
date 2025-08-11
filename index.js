const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();


const app = express();
app.use(cors());
app.use(express.json());

const SECRET = process.env.JWT_SECRET;
 // troca depois para variável ambiente

// Abre (ou cria) banco SQLite
const db = new sqlite3.Database('./database.sqlite', (err) => {
  if (err) {
    console.error(err.message);
  } else {
    console.log('Conectado ao banco SQLite.');
  }
});

// Cria tabelas se não existirem
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS tarefas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    texto TEXT,
    concluida INTEGER,
    usuario_id INTEGER,
    FOREIGN KEY(usuario_id) REFERENCES usuarios(id)
  )`);
});

// Rota de cadastro (para criar usuários)
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if(!username || !password) return res.status(400).json({ error: "Usuário e senha obrigatórios." });
  
  try {
    const hash = await bcrypt.hash(password, 10);
    db.run(`INSERT INTO usuarios (username, password) VALUES (?, ?)`, [username, hash], function(err) {
      if(err) return res.status(400).json({ error: "Usuário já existe." });
      res.json({ id: this.lastID, username });
    });
  } catch {
    res.status(500).json({ error: "Erro ao cadastrar usuário." });
  }
});

// Rota de login
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if(!username || !password) return res.status(400).json({ error: "Usuário e senha obrigatórios." });

  db.get(`SELECT * FROM usuarios WHERE username = ?`, [username], async (err, row) => {
    if(err) return res.status(500).json({ error: "Erro no banco." });
    if(!row) return res.status(400).json({ error: "Usuário não encontrado." });

    const valido = await bcrypt.compare(password, row.password);
    if(!valido) return res.status(400).json({ error: "Senha incorreta." });

    const token = jwt.sign({ id: row.id, username: row.username }, SECRET, { expiresIn: '1h' });
    res.json({ token });
  });
});

// Middleware para autenticar JWT
function autenticarToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: "Token não fornecido." });

  jwt.verify(token, SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: "Token inválido." });
    req.user = user;
    next();
  });
}

// Rota pegar tarefas do usuário logado
app.get('/tarefas', autenticarToken, (req, res) => {
  db.all(`SELECT * FROM tarefas WHERE usuario_id = ?`, [req.user.id], (err, rows) => {
    if(err) return res.status(500).json({ error: "Erro ao buscar tarefas." });
    res.json(rows);
  });
});

// Rota adicionar tarefa
app.post('/tarefas', autenticarToken, (req, res) => {
  const { texto } = req.body;
  if(!texto) return res.status(400).json({ error: "Texto obrigatório." });

  db.run(`INSERT INTO tarefas (texto, concluida, usuario_id) VALUES (?, 0, ?)`, [texto, req.user.id], function(err) {
    if(err) return res.status(500).json({ error: "Erro ao adicionar tarefa." });
    res.json({ id: this.lastID, texto, concluida: 0, usuario_id: req.user.id });
  });
});

// Rota para alternar conclusão
app.patch('/tarefas/:id', autenticarToken, (req, res) => {
  const tarefaId = req.params.id;

  // Verifica se a tarefa pertence ao usuário
  db.get(`SELECT * FROM tarefas WHERE id = ? AND usuario_id = ?`, [tarefaId, req.user.id], (err, row) => {
    if(err) return res.status(500).json({ error: "Erro no banco." });
    if(!row) return res.status(404).json({ error: "Tarefa não encontrada." });

    const novaConclusao = row.concluida ? 0 : 1;
    db.run(`UPDATE tarefas SET concluida = ? WHERE id = ?`, [novaConclusao, tarefaId], function(err) {
      if(err) return res.status(500).json({ error: "Erro ao atualizar tarefa." });
      res.json({ id: tarefaId, concluida: novaConclusao });
    });
  });
});

// Rota para remover tarefa
app.delete('/tarefas/:id', autenticarToken, (req, res) => {
  const tarefaId = req.params.id;

  db.run(`DELETE FROM tarefas WHERE id = ? AND usuario_id = ?`, [tarefaId, req.user.id], function(err) {
    if(err) return res.status(500).json({ error: "Erro ao deletar tarefa." });
    if(this.changes === 0) return res.status(404).json({ error: "Tarefa não encontrada." });
    res.json({ message: "Tarefa removida." });
  });
});

// Start do servidor
const PORT = 4000;
app.listen(PORT, () => {
  console.log(`Backend rodando em http://localhost:${PORT}`);
});
