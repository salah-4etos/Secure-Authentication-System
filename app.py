from flask import Flask, render_template, request, redirect, url_for, flash, session
from models import db, User, bcrypt
from auth_utils import generate_totp_secret, save_qrcode_static
import os, pyotp

app = Flask(__name__)

# Configuration
base_dir = os.path.abspath(os.path.dirname(__file__))
app.config['SECRET_KEY'] = 'secure_auth_project_2026'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(base_dir, 'database.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize Extensions
db.init_app(app)
bcrypt.init_app(app)

# Database Initialization
with app.app_context():
    db.create_all()

# --- Routes ---

@app.route('/')
def index():
    return redirect(url_for('register'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # Get data from the registration form [cite: 17, 18, 19, 21]
        username = request.form.get('username')
        password = request.form.get('password')
        role = request.form.get('role')

        # Prevent duplicate usernames [cite: 15, 16]
        if User.query.filter_by(username=username).first():
            flash('Username already exists!')
            return redirect(url_for('register'))

        # Generate 2FA secret and save the QR image locally 
        secret = generate_totp_secret()
        qr_path = save_qrcode_static(secret, username)
        
        # Create user instance and hash the password [cite: 22, 23, 24, 95]
        new_user = User(username=username, role=role, two_fa_secret=secret)
        new_user.set_password(password) # Uses Bcrypt hashing
        
        # Save user to the database [cite: 56, 57, 65]
        db.session.add(new_user)
        db.session.commit()

        # Render the QR code setup page [cite: 106, 119]
        return render_template('show_qr.html', qr_path=qr_path, secret=secret)

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form.get('username')).first()
        if user and user.check_password(request.form.get('password')):
            session['temp_user_id'] = user.id
            return redirect(url_for('verify_2fa'))
        flash('Invalid credentials')
    return render_template('login.html')

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if 'temp_user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        token = request.form.get('token')
        user = User.query.get(session['temp_user_id'])
        totp = pyotp.TOTP(user.two_fa_secret)
        if totp.verify(token):
            session.pop('temp_user_id')
            session['user_id'] = user.id
            session['role'] = user.role
            return redirect(url_for('dashboard'))
        flash('Invalid 2FA code')
    return render_template('verify_2fa.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', role=session['role'])

# --- Strict Role-Based Access Control ---

@app.route('/admin')
def admin_page():
    # Only Admin -> /admin
    if session.get('role') != 'Admin':
        return "<h1>403 Forbidden</h1><p>Access restricted to Admins only.</p>", 403
    user = User.query.get(session['user_id'])
    return "<h1>Admin Panel</h1><p>Welcome {}, Authorized Admin.</p>".format(user.username)

@app.route('/manager')
def manager_page():
    # Only Manager -> /manager (Admin is blocked here now)
    if session.get('role') != 'Manager':
        return "<h1>403 Forbidden</h1><p>Access restricted to Managers only.</p>", 403
    user = User.query.get(session['user_id'])
    return "<h1>Manager Dashboard</h1><p>Welcome {}, Authorized Manager.</p>".format(user.username)

@app.route('/profile')
def profile_page():
    # Only User -> /profile
    if session.get('role') != 'User':
        return "<h1>403 Forbidden</h1><p>Access restricted to Users only.</p>", 403
    user = User.query.get(session['user_id'])
    return "<h1>User Profile</h1><p>Welcome {}, to your private profile.</p>".format(user.username)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)