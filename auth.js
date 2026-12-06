const bcrypt = require('bcrypt');
const db = require('./database');

const SALT_ROUNDS = 12;

function registerUser(username, email, password) {
    if (
        typeof username !== 'string' ||
        typeof email !== 'string' ||
        typeof password !== 'string'
    ) {
        throw new Error('All fields must be valid text.');
    }

    username = username.trim();
    email = email.trim().toLowerCase();

    if (!username || !email || !password) {
        throw new Error('All fields are required.');
    }

    if (username.length < 3 || username.length > 30) {
        throw new Error('Username must be 3 to 30 characters.');
    }

    if (email.length > 254 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new Error('Please enter a valid email address.');
    }

    if (password.length < 8 || password.length > 72) {
        throw new Error('Password must be 8 to 72 characters.');
    }

    const passwordHash = bcrypt.hashSync(password, SALT_ROUNDS);

    const insertUser = db.prepare(`
        INSERT INTO users (username, email, password_hash)
        VALUES (?, ?, ?)
    `);

    return insertUser.run(username, email, passwordHash);
}

function loginUser(username, password) {
    if (
        typeof username !== 'string' ||
        typeof password !== 'string' ||
        !username ||
        !password
    ) {
        return null;
    }

    const user = db.prepare(
        'SELECT * FROM users WHERE username = ?'
    ).get(username.trim());

    if (!user) {
        return null;
    }

    const passwordMatches = bcrypt.compareSync(
        password,
        user.password_hash
    );

    if (!passwordMatches) {
        return null;
    }

    return {
        id: user.id,
        username: user.username,
        email: user.email
    };
}

module.exports = { registerUser, loginUser };
