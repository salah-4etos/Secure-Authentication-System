from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt

db = SQLAlchemy()
bcrypt = Bcrypt()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True) # [cite: 58]
    username = db.Column(db.String(50), unique=True, nullable=False) # [cite: 61]
    password_hash = db.Column(db.String(128), nullable=False) # [cite: 62]
    role = db.Column(db.String(20), nullable=False)  # Admin, Manager, User [cite: 63, 67]
    two_fa_secret = db.Column(db.String(32)) # [cite: 64]

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)