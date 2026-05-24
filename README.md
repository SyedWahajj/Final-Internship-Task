# Cybersecurity Internship Project

## Overview
This project is a simple Node.js web application developed during my cybersecurity internship to understand common web security vulnerabilities and how they can be fixed. The application was tested for weaknesses and then improved step by step using different security techniques.

## Features
- XSS protection using output sanitization  
- Input validation using `validator`  
- Password hashing using `bcrypt`  
- JWT-based authentication  
- Security headers using `Helmet`  
- Rate limiting against brute-force attacks  
- CSRF protection using `csurf`  
- API key protection for secure routes  
- CORS configuration  
- Logging and monitoring using `Winston`  
- OWASP ZAP security scanning and dependency auditing  

## How to Run

### Install dependencies
```bash
npm install
Start the server
npm start
Open in browser
http://localhost:5006
Project Structure
index.js → Main backend application
security.log → Application logs
Summary

In this project, I explored common web vulnerabilities such as XSS, insecure authentication, weak input handling and CSRF attacks. Different security improvements were implemented throughout the internship, and the application was tested again to verify that the vulnerabilities were properly mitigated.