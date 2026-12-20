CREATE DATABASE IF NOT EXISTS jobguard CHARACTER SET utf8mb4;
USE jobguard;
CREATE TABLE IF NOT EXISTS reported_postings (
  id INT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(255),
  company VARCHAR(255),
  contact_email VARCHAR(255),
  contact_phone VARCHAR(50),
  url VARCHAR(500),
  text_hash CHAR(64),
  text MEDIUMTEXT,
  risk_score INT,
  reason TEXT,
  reported_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX (contact_email), INDEX (company), INDEX (contact_phone), INDEX (text_hash)
);
