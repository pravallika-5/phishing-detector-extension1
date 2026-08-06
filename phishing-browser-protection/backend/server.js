const express = require('express');
const axios = require('axios');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

app.post('/check-url', async (req, res) => {
    try {
        const url = req.body.url;

        const response = await axios.post('http://localhost:5000/predict', {
            url: url
        });

        res.json(response.data);

    } catch (error) {
        res.status(500).json({ error: "Error checking URL" });
    }
});

app.listen(3000, () => {
    console.log("Backend running on http://localhost:3000");
});