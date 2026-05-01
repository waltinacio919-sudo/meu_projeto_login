
/*Aqui tratamos o Register (com hash de senha) e o Login.*/

const db = require('../config/db');

const bcrypt = require('bcrypt');

const jwt = require('jsonwebtoken');



exports.register = async (req, res) => {

    const { name, email, password } = req.body;

    const hash = await bcrypt.hash(password, 10);

    

    try {

        await db.execute('INSERT INTO users (name, email, password) VALUES (?, ?, ?)', [name, email, hash]);

        res.status(201).json({ message: "Usuário criado!" });

    } catch (err) {

        res.status(500).json({ error: err.message });

    }

};



exports.login = async (req, res) => {

    const { email, password } = req.body;

    const [users] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);



    if (users.length === 0) return res.status(401).json({ message: "Usuário não encontrado" });



    const user = users[0];

    const match = await bcrypt.compare(password, user.password);



    if (match) {

        const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_KEY, { expiresIn: "1h" });

        return res.status(200).json({ message: "Logado com sucesso", token });

    }

    res.status(401).json({ message: "Senha incorreta" });

};