const { pool } = require('./db');

async function dbTest() {
    try { 
        const result = await pool.query("SELECT NOW()"); 

        console.log(result.rows);
    } catch (error){
        console.error('Database query error:', error);
        throw error;
    } finally {
        await pool.end();
    }
}

dbTest();