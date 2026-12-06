
require('dotenv').config();

const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const { registerUser, loginUser } = require('./src/auth');

const app = express();

app.use(helmet());
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// Session configuration
app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false, // Use true when deployed over HTTPS
        sameSite: 'strict',
        maxAge: 15 * 60 * 1000
    }
}));

// Login rate limiting
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    message: 'Too many login attempts. Please try again later.'
});

// Registration rate limiting
const registerLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    message: 'Too many registration attempts. Please try again later.'
});

// Home route
app.get('/', (req, res) => {
    res.send('Secure Authentication Lab is running!');
});

// Registration route
app.post('/register', registerLimiter, (req, res) => {
    try {
        const { username, email, password } = req.body;

        registerUser(username, email, password);

        res.status(201).send('Registration successful!');
    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
            return res.status(409).send(
                'Username or email already exists.'
            );
        }

        if (
            error.message === 'All fields are required.' ||
            error.message === 'All fields must be valid text.' ||
            error.message === 'Username must be 3 to 30 characters.' ||
            error.message === 'Please enter a valid email address.' ||
            error.message === 'Password must be 8 to 72 characters.'
        ) {
            return res.status(400).send(error.message);
        }

        console.error('Registration error:', error.message);
        return res.status(500).send('Registration failed.');
    }
});

// Login route with session fixation protection
app.post('/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;

    const user = loginUser(username, password);

    if (!user) {
        return res.status(401).send(
            'Invalid username or password.'
        );
    }

    req.session.regenerate((error) => {
        if (error) {
            return res.status(500).send(
                'Could not create a secure session.'
            );
        }

        req.session.user = user;

        req.session.save((error) => {
            if (error) {
                return res.status(500).send(
                    'Could not save the session.'
                );
            }

            res.send('Login successful!');
        });
    });
});

// Protected dashboard route
app.get('/dashboard', (req, res) => {
    if (!req.session.user) {
        return res.status(401).send('Please log in first.');
    }

    res.send(`Welcome ${req.session.user.username}!`);
});

// Logout route
app.post('/logout', (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            return res.status(500).send('Logout failed.');
        }

        res.clearCookie('connect.sid');
        res.send('Logged out successfully.');
    });
});

// Start server
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
