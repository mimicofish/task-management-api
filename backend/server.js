require('dotenv').config();
const { pool } = require('./db');
const authRoutes = require('./routes/authRoutes');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const express = require('express');
const crypto = require('crypto'); 

const app = express();
const PORT = 3000;

const cors = require('cors');

const authenticateToken = require('./middleware/authMiddleware');

app.use(cors());

app.use(express.json());
app.use('/api', authRoutes);

app.get('/', (req, res) => {
    res.send('Hello nig');
});

app.get('/api/status', (req, res) => {
    res.json({
        app: 'Task Manager',
        status: 'running'
    });
});

app.get('/api/projects', authenticateToken, async (req, res) => {
    const user_id = req.user.id;
    try {
        const userResult = await pool.query("SELECT * FROM users Where id = $1",
            [user_id]
        );
        if (userResult.rows[0] === undefined) {
            return res.status(404).json({
                message: "User not found"
            });
        };

        const result = await pool.query("SELECT * FROM projects WHERE user_id = $1", 
            [user_id]
        ); 

        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).send('Database Error');
    }
});

app.post('/api/:id/projects', async (req, res) => {
    const user_id = req.params.id;
    let name = req.body.name;
    const description = req.body.description;
    try {
        if (typeof name !== "string") {
            return res.status(400).json({
                message: "Project must be a string"
            });
        };

        if (!name || !name.trim()) {
            return res.status(400).json({
                message: "Project name required"
            });
        };

        name = name.trim();

        const result = await pool.query("INSERT INTO projects (user_id, name, description) VALUES ($1, $2, $3) RETURNING *", 
            [user_id, name, description]
        ); 

        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: 'Internal server error'
        });
    }
});

app.get('/api/projects/:id', authenticateToken, async (req, res) => {
    const projectId = req.params.id;
    const user_id = req.user.id;
    try {
        const result = await pool.query("SELECT * FROM projects WHERE id = $1 AND user_id = $2",
            [projectId, user_id]
        );

        if (result.rows[0] === undefined) {
            return res.status(404).json({
                message: 'Project Not Found'
            });
        }; 

        res.json(result.rows[0]);       
    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: 'Internal server error'
        });
    }
});

app.patch('/api/projects/:id', authenticateToken, async (req, res) => {
    const projectId = req.params.id;
    const description = req.body.description;
    const user_id = req.user.id;

    try {
        const result = await pool.query("UPDATE projects SET description = $1 WHERE id = $2 AND user_id = $3 RETURNING *",
            [description, projectId, user_id]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                message: 'Project Not Found'
            });
        }; 

        res.json(result.rows[0]);       
    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: 'Internal server error'
        });
    }
});

app.delete('/api/projects/:id', authenticateToken, async (req, res) => {
    const projectId = req.params.id;
    const user_id = req.user.id;

    try {
        const result = await pool.query("DELETE FROM projects WHERE id = $1 AND user_id = $2 RETURNING*",
            [projectId, user_id]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                message: 'Project Not Found'
            });
        };

        res.json({
            message: 'Project Deleted'
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: 'Internal server error'
        });
    }   
});

app.get('/api/profile', authenticateToken, (req, res) => {
    res.json({
        message: "Authentication success",
        user: req.user
    });
})

app.post('/api/projects/:projectId/tasks', authenticateToken, async (req, res) => {
    const projectId = req.params.projectId;
    const userId = req.user.id;

    try {
        const result = await pool.query("SELECT * FROM projects WHERE id = $1 AND user_id = $2", 
            [projectId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: "Project not found"
            });
        };

        const { title, description = null, status } = req.body;

        if (typeof title !== 'string' || title.trim().length === 0) {
            return res.status(400).json({
                message: "Title must be filled"
            });
        };

        if (description !== null && typeof description !== 'string') {
            return res.status(400).json({
                message: "Invalid description value"
            });
        };

        const allowedStatus = ['Todo', 'In Progress', 'Done'];

        if (status !== undefined) {
            if (typeof status !== 'string' || !allowedStatus.includes(status)) {
                return res.status(400).json({
                    message: "Status must be one from (Todo, In Progress, Done)"
                });        
            };
        };

        const finalResult = await pool.query("INSERT INTO tasks (project_id, title, description, status) VALUES ($1, $2, $3, $4) RETURNING *",
            [projectId, title, description, status]
        );

        res.status(201).json({
            message: "Task created successfully",
            task: finalResult.rows[0]
        });

    } catch (error) {
        res.status(500).json({
            message: "Internal server error"
        });
    }
});

app.get('/api/projects/:projectId/tasks', authenticateToken, async (req, res) => {
    const projectId = req.params.projectId;
    const userId = req.user.id;

    try {
        const result = await pool.query("SELECT * FROM projects WHERE id = $1 AND user_id = $2",
            [projectId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: "Project not found"
            });
        };

        const finalResult = await pool.query("SELECT * FROM tasks WHERE project_id = $1",
            [projectId]
        );

        res.status(200).json({
            tasks: finalResult.rows
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: "Internal server error"
        });
    }
})

app.patch('/api/tasks/:taskId', authenticateToken, async (req, res) => {
    const taskId = req.params.taskId;
    const userId = req.user.id;

    try {

        const result = await pool.query("SELECT * FROM tasks JOIN projects ON tasks.project_id = projects.id WHERE tasks.id = $1 AND projects.user_id = $2",
            [taskId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: "Task not found"
            });
        };

        const { title, description, status } = req.body;

        if (title !== undefined) {
            if (typeof title !== 'string' || title.trim().length === 0) {
                return res.status(400).json({
                    message: "Title must be filled"
                });
            };
        }

        if (description !== undefined) {
            if (description !== null && typeof description !== 'string') {
                return res.status(400).json({
                    message: "Invalid description value"
                });
            };
        }

        const allowedStatus = ['Todo', 'In Progress', 'Done'];

        if (status !== undefined) {
            if (typeof status !== 'string' || !allowedStatus.includes(status)) {
                return res.status(400).json({
                    message: "Status must be one from (Todo, In Progress, Done)"
                });
            };
        }
        
        const oldTask = result.rows[0];

        const finalTitle = title !== undefined ? title : oldTask.title;
        const finalDescription = description !== undefined ? description : oldTask.description;
        const finalStatus = status !== undefined ? status : oldTask.status;

        const finalResult = await pool.query("UPDATE tasks SET title = $1, description = $2, status = $3 WHERE id = $4 AND project_id IN (SELECT id FROM projects WHERE user_id = $5) RETURNING *", 
            [finalTitle, finalDescription, finalStatus, taskId, userId]
        );

        if (finalResult.rows.length === 0) {
            return res.status(404).json({
                message: 'Task not found'
            });
        };

        res.status(200).json({
            task: finalResult.rows[0],
            message: 'Task updated successfully' 
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: "Internal server error"
        });
    }
})

app.delete('/api/tasks/:taskId', authenticateToken, async (req, res) => {
    const taskId = req.params.taskId;
    const userId = req.user.id;

    try {

        const result = await pool.query("SELECT * FROM tasks JOIN projects ON tasks.project_id = projects.id WHERE tasks.id = $1 AND projects.user_id = $2",
            [taskId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: "Task not Found"
            });
        }

        const finalResult = await pool.query("DELETE FROM tasks WHERE id = $1 AND project_id IN (SELECT id FROM projects WHERE user_id = $2) RETURNING *",
            [taskId, userId]
        );

        if (finalResult.rows.length === 0) {
            return res.status(404).json({
                message: "Task not found"
            });
        }

        res.status(200).json({
            message: "Task deleted successfully",
            task: finalResult.rows[0]
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            message: "Internal server error"
        });
    }
})

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});