const mysql = require('mysql2');

const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: 'best9876',
  database: 'taskdb'
});

db.connect((err) => {
  if (err) {
    console.error("Database connection failed ..", err.message);
    process.exit(1);
  } else {
    console.log("MySQL Connected ..");
  }
});

module.exports = db;