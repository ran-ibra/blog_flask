import os
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import uuid 
import functools
from markupsafe import Markup
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.config['SECRET_KEY'] = '12345678'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'database.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Upload settings
app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'static', 'pics')
app.config['MAX_CONTENT_LENGTH'] = 4 * 1024 * 1024  # 4 MB max upload
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

db = SQLAlchemy(app)


# Custom Jinja2 filter to convert newlines to <br> tags
@app.template_filter('nl2br')
def nl2br_filter(text):
    """Convert newlines to HTML line breaks."""
    if not text:
        return ''
    # Replace \n with <br> and mark as safe HTML
    return Markup(text.replace('\n', '<br>\n'))


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    posts = db.relationship('Post', backref='owner', lazy=True)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(140), nullable=False)
    body = db.Column(db.Text, nullable=False)
    image_filename = db.Column(db.String(200), nullable=True)  # store filename only
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)


def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def save_image(file_storage):
    """Save uploaded file securely, return filename (only filename, not path)."""
    if not file_storage:
        return None
    filename = secure_filename(file_storage.filename)
    if filename == '':
        return None
    if not allowed_file(filename):
        return None

    # prepend a uuid to avoid collisions
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    destination = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)
    file_storage.save(destination)
    return unique_name

def delete_image_if_exists(filename):
    if not filename:
        return
    path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    try:
        if os.path.exists(path):
            os.remove(path)
    except Exception as e:
        app.logger.warning(f"Could not remove file {path}: {e}")

def login_required(func):
    from functools import wraps
    @wraps(func)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for('login'))
        return func(*args, **kwargs)
    return wrapper


@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username','').strip()
        password = request.form.get('password','')
        confirm = request.form.get('confirm','')
        if not username or not password:
            flash("Username and password required.", "danger")
            return redirect(url_for('register'))
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('register'))
        if User.query.filter_by(username=username).first():
            flash("Username already taken.", "danger")
            return redirect(url_for('register'))
        u = User(username=username)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        flash("Account created. Please log in.", "success")
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username','').strip()
        password = request.form.get('password','')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash("Logged in.", "success")
            return redirect(url_for('index'))
        flash("Invalid credentials.", "danger")
        return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for('index'))


@app.route('/')
def index():
    posts = Post.query.order_by(Post.created_at.desc()).all()
    return render_template('index.html', posts=posts)

@app.route('/post/<int:post_id>')
def view_post(post_id):
    p = Post.query.get_or_404(post_id)
    return render_template('view_post.html', post=p)

@app.route('/create', methods=['GET','POST'])
@login_required
def create_post():
    if request.method == 'POST':
        title = request.form.get('title','').strip()
        body = request.form.get('body','').strip()
        file = request.files.get('image')
        if not title or not body:
            flash("Title and body are required.", "danger")
            return redirect(url_for('create_post'))

        filename = None
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("Invalid file type. Allowed: png, jpg, jpeg, gif", "danger")
                return redirect(url_for('create_post'))
            filename = save_image(file)
            if not filename:
                flash("Failed to save image.", "danger")
                return redirect(url_for('create_post'))

        post = Post(title=title, body=body, image_filename=filename, user_id=session['user_id'])
        db.session.add(post)
        db.session.commit()
        flash("Post created.", "success")
        return redirect(url_for('view_post', post_id=post.id))
    return render_template('create_post.html')

@app.route('/edit/<int:post_id>', methods=['GET','POST'])
@login_required
def edit_post(post_id):
    post = Post.query.get_or_404(post_id)
    # Ownership check
    if post.user_id != session.get('user_id'):
        abort(403)

    if request.method == 'POST':
        title = request.form.get('title','').strip()
        body = request.form.get('body','').strip()
        file = request.files.get('image')
        replace_image = request.form.get('replace_image')  

        if not title or not body:
            flash("Title and body are required.", "danger")
            return redirect(url_for('edit_post', post_id=post.id))

        # If a new file uploaded -> replace old image
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("Invalid file type.", "danger")
                return redirect(url_for('edit_post', post_id=post.id))
            new_filename = save_image(file)
            if new_filename:
                delete_image_if_exists(post.image_filename)
                post.image_filename = new_filename

        if replace_image == 'remove':
            delete_image_if_exists(post.image_filename)
            post.image_filename = None

        post.title = title
        post.body = body
        db.session.commit()
        flash("Post updated.", "success")
        return redirect(url_for('view_post', post_id=post.id))

    return render_template('edit_post.html', post=post)

@app.route('/delete/<int:post_id>', methods=['POST'])
@login_required
def delete_post(post_id):
    post = Post.query.get_or_404(post_id)
    if post.user_id != session.get('user_id'):
        abort(403)
    # delete image file if exists
    delete_image_if_exists(post.image_filename)
    db.session.delete(post)
    db.session.commit()
    flash("Post deleted.", "info")
    return redirect(url_for('index'))


@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403

@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(debug=True)
