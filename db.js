const {Pool} = require('pg')
require('dotenv').config()

const pool = new Pool ({
    connectionString: process.env.DATABASE_URL,
    ssl:{rejectUnauthorized : false}
})

pool.query('SELECT NOW()',(err,res) => {
    if(err){
        console.error("Database connection Failed")
    }else{
        console.log("Database connection Sucessfull.")
    }
})

module.exports = pool