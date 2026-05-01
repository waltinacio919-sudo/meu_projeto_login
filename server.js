/* Aqui mudei a lógica para aceitar o Username no Login e todos os campos no Registro.*/
require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./config/db');


const app = express();
app.use(express.json());

// --- ROTA DE REGISTRO (Baseada no seu Print) ---
app.post('/register', async (req, res) => {
    const { nome_completo, username, email, telefone, senha, confirmarSenha } = req.body;

    // Validação básica de confirmação de senha
    if (senha !== confirmarSenha) {
        return res.status(400).send("As senhas não coincidem.");
    }

    try {
        const senhaHashed = await bcrypt.hash(senha, 10);
        
        await db.execute(
            'INSERT INTO usuarios (nome_completo, username, email, telefone, senha) VALUES (?, ?, ?, ?, ?)', 
            [nome_completo, username, email, telefone, senhaHashed]
        );
        
        res.status(201).send("Jogador registrado com sucesso!");
    } catch (error) {
        res.status(500).send("Erro ao registrar: " + error.message);
    }
});

// --- ROTA DE LOGIN (Usando Username conforme o Print) ---
app.post('/login', async (req, res) => {
    const { username, senha } = req.body;

    try {
        // Procuramos pelo Username (conforme o campo "Username" do print)
        const [rows] = await db.execute('SELECT * FROM usuarios WHERE username = ?', [username]);
        
        if (rows.length === 0) return res.status(401).send("Usuário não encontrado.");

        const usuario = rows[0];
        const senhaCorreta = await bcrypt.compare(senha, usuario.senha);

        if (!senhaCorreta) return res.status(401).send("Senha incorreta.");

        const token = jwt.sign({ id: usuario.id, user: usuario.username }, process.env.JWT_SECRET, { expiresIn: '1h' });
        
        res.json({ 
            message: "Bem-vindo!", 
            token: token,
            usuario: { nome: usuario.nome_completo, username: usuario.username }
        });
    } catch (error) {
        res.status(500).send("Erro no servidor.");
    }
});

app.listen(3000, () => console.log("Servidor rodando em http://localhost:3000"));