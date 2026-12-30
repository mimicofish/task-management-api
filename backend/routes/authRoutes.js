const express = require('express');
const router = express.Router();

const { pool } = require('../db');
const bcrypt = require('bcrypt');

const jwt = require('jsonwebtoken');
const crypto = require('crypto');

router.post('/register', async (req, res) => {
    const { username, email, password } = req.body;

    if (
        typeof username !== 'string' || !username?.trim() ||
        typeof email !== 'string' || !email?.trim() ||
        typeof password !== 'string' || !password?.trim() 
    )   {
            return res.status(400).json({
                message: 'Must be filled'
        })
    };

    const cleanUsername = username.trim();
    const cleanEmail = email.trim();

    try {
        const result = await pool.query("SELECT username, email FROM users WHERE username = $1 OR email = $2 LIMIT 1", 
            [cleanUsername, cleanEmail]
        );

        if (result.rows.length > 0) {
            return res.status(409).json({
                message: 'Username or email already exist'
            });
        };
    } catch (error) {
        console.error(error);
        return res.status(500).json({
            message: 'Internal Server Error'
        });
    }


    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = await pool.query("INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING *", 
            [cleanUsername, cleanEmail, hashedPassword]
        ); 
    
        const { id, username: newUsername, email: newEmail, created_at } = newUser.rows[0]; 
        return res.status(201).json({
            id,
            username: newUsername,
            email: newEmail,
            created_at
        });
    } catch (error) {
        console.error(error);
        return res.status(500).json({
            message: 'Internal Server Error'
        });
    }
});

router.post('/login', async (req, res)=> {
    const { email, password } = req.body;

    if (
        typeof email !== 'string' || !email?.trim() ||
        typeof password !== 'string' || !password?.trim() 
    )   {
            return res.status(400).json({
                message: 'Must be filled'
        });
    };

    const cleanEmail = email.trim();

    try{
        const result = await pool.query("SELECT * FROM users WHERE email = $1 LIMIT 1", 
            [cleanEmail]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                message: 'Invalid email or password'
            });
        };

        const user = result.rows[0];

        const check = await bcrypt.compare(password, user.password_hash);

        if (!check) {
            return res.status(401).json({
                message: 'Invalid email or password'
            });
        };

        const token = jwt.sign(
            { id: user.id }, 
            process.env.JWT_SECRET, 
            { expiresIn: '1h' }
        );

        const refreshToken = crypto.randomBytes(64).toString('hex');
        const tokenHash = crypto.createHash('sha256')
                                .update(refreshToken)
                                .digest('hex');

        const expiresAt = new Date(
            Date.now() + 7 * 24 * 60 * 60 * 1000
        );

        await pool.query("INSERT INTO refresh_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
            [tokenHash, user.id, expiresAt]
        );

        const { id, username, email: userEmail } = user;

        res.status(200).json({
            message: 'Login Successful',
            token,
            refreshToken,
            user: {
                id,
                username: username,
                email: userEmail
            }
        })
    } catch (error) {
        console.log(error);
         return res.status(500).json({
            message: 'Internal server error'
        });
    }
});

router.post('/refresh', async (req, res) => {
    const { refreshToken } = req.body;

    if (typeof refreshToken !== 'string' || refreshToken.length === 0 || refreshToken.trim().length === 0 ) {
        return res.status(400).json({
            message: "Refresh token required"
        });
    };
    
    const client = await pool.connect();
    //taking connection from pool

    try {
        await client.query("BEGIN");

        const tokenHash = crypto.createHash('sha256')
                        .update(refreshToken)
                        .digest('hex');

        const result = await client.query("SELECT * FROM refresh_tokens   WHERE token_hash = $1",
            [tokenHash]
        );

        const storedToken = result.rows[0];

        if (storedToken === undefined) {
            await client.query("ROLLBACK");

            return res.status(401).json({
                message: "Invalid refresh token"
            });
        }

        if (storedToken.revoked_at !== null) {
            await client.query("ROLLBACK");

            return res.status(401).json({
                message: "Invalid or expired token"
            });
        };

        if (new Date(storedToken.expires_at).getTime() < Date.now()) {
            await client.query("ROLLBACK");

            return res.status(401).json({
                message: "Expired token"
            });
        };

        const newAccessToken = jwt.sign(
            {id: storedToken.user_id},
            process.env.JWT_SECRET,
            {expiresIn: '1h'}
        );

        const resultUpdateToken = await client.query("UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE id = $1 AND revoked_at IS NULL RETURNING id",
            [storedToken.id]
        );

        if (resultUpdateToken.rowCount === 0) {
            await client.query("ROLLBACK");

            return res.status(401).json({
                message: "Invalid or expired token"
            });
        };

        const newRefreshToken = crypto.randomBytes(64).toString('hex');
        const newTokenHash = crypto.createHash('sha256')
                                    .update(newRefreshToken)
                                    .digest('hex');

        const newExpiresAt = new Date(
            Date.now() + 10 * 1000
        );

        await client.query("INSERT INTO refresh_tokens (token_hash, user_id,  expires_at) VALUES ($1, $2, $3)",
            [newTokenHash, storedToken.user_id, newExpiresAt]
        );
        
        await client.query("COMMIT");

        return res.status(200).json({
            message: 'Token Refreshed',
            newAccessToken,
            newRefreshToken
        });
    
    } catch (error) {
        try{
            await client.query("ROLLBACK");
        } catch (rollbackError) {
            console.error(rollbackError);
        }

        console.log(error);
        return res.status(500).json({
            message: 'Internal server error'
        });
    } finally {
        client.release();
    }
});

router.post('/logout', async (req, res) => {
    const { refreshToken } = req.body;

    try {
        
        if (typeof refreshToken !== 'string' || refreshToken.length === 0 || refreshToken.trim().length === 0) {
            return res.status(400).json({
                message: "Refresh token required"
            });
        };

        const tokenHash = crypto.createHash('sha256')
                                .update(refreshToken)
                                .digest('hex');

        const result = await pool.query("UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = $1 AND revoked_at IS NULL RETURNING id",
            [tokenHash]
        );

        if (result.rowCount === 0) {
            return res.status(401).json({
                message: "Invalid or revoked token"
            });
        };

        return res.status(200).json({
            message: "Logout successful"
        });
    
    } catch (error) {
        console.error(error);
        return res.status(500).json({
            message: "Internal server error"
        });
    };
}); 

module.exports = router;