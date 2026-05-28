import os, io, json, hmac, hashlib, uuid
from functools import wraps
from datetime import datetime
from urllib.parse import urljoin
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import desc, or_
from dotenv import load_dotenv
import qrcode
from reportlab.lib.pagesizes import A4
from reportlab.lib.colors import HexColor
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas
from reportlab.pdfbase.pdfmetrics import stringWidth
from PyPDF2 import PdfReader, PdfWriter

load_dotenv()
app = Flask(__name__, template_folder='templates', static_folder='static')
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///certificates.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
SIGNING_SECRET = os.getenv('CERTIFICATE_SIGNING_SECRET', 'dev-certificate-secret')
BASE_URL = os.getenv('BASE_URL', 'http://127.0.0.1:5000').rstrip('/') + '/'
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), nullable=False, default='verifier')
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    def set_password(self, password): self.password_hash = generate_password_hash(password)
    def check_password(self, password): return check_password_hash(self.password_hash, password)

class Certificate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    cert_id = db.Column(db.String(40), unique=True, nullable=False, index=True)
    candidate_name = db.Column(db.String(255), nullable=False)
    issue_date = db.Column(db.String(50), nullable=False)
    issuing_authority = db.Column(db.String(255), nullable=False)
    issuer_name = db.Column(db.String(255), nullable=False)
    issuer_details = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=False)
    extra_details = db.Column(db.Text, nullable=True)
    signature = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(20), default='valid', nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_email = db.Column(db.String(255), nullable=True)
    action = db.Column(db.String(80), nullable=False)
    entity_type = db.Column(db.String(80), nullable=False)
    entity_id = db.Column(db.String(255), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

@login_manager.user_loader
def load_user(user_id): return User.query.get(int(user_id))

def log_event(action, entity_type, entity_id=None, details=None):
    db.session.add(AuditLog(actor_email=current_user.email if current_user.is_authenticated else None, action=action, entity_type=entity_type, entity_id=entity_id, details=details or ''))
    db.session.commit()

def role_required(*roles):
    def dec(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user.role not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return dec

def generate_cert_id():
    raw = uuid.uuid4().hex[:12].upper()
    return f'CERT-{raw[:4]}-{raw[4:8]}-{raw[8:12]}'

def canonical_payload(c):
    return json.dumps({'cert_id': c.cert_id,'candidate_name': c.candidate_name,'issue_date': c.issue_date,'issuing_authority': c.issuing_authority,'issuer_name': c.issuer_name,'issuer_details': c.issuer_details or '','description': c.description,'extra_details': c.extra_details or ''}, sort_keys=True, separators=(',', ':'))

def sign_payload(payload):
    return hmac.new(SIGNING_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()

def build_verify_url(cert_id):
    return urljoin(BASE_URL, f'certificate/{cert_id}')

def qr_image(data):
    qr = qrcode.QRCode(version=2, box_size=5, border=2)
    qr.add_data(data); qr.make(fit=True)
    img = qr.make_image(fill_color='black', back_color='white')
    bio = io.BytesIO(); img.save(bio, format='PNG'); bio.seek(0); return bio

def fit_text(c, text, x, y, max_width, font_name='Helvetica-Bold', font_size=24):
    size = font_size
    while size > 10 and stringWidth(text, font_name, size) > max_width: size -= 1
    c.setFont(font_name, size); c.drawCentredString(x, y, text)

def generate_pdf(cert):
    buffer = io.BytesIO(); c = canvas.Canvas(buffer, pagesize=A4); width, height = A4
    c.setStrokeColor(HexColor('#0f4c5c')); c.setLineWidth(4); c.rect(30, 30, width-60, height-60); c.setLineWidth(1); c.rect(42, 42, width-84, height-84)
    c.setFillColor(HexColor('#0f172a')); c.setFont('Helvetica-Bold', 28); c.drawCentredString(width/2, height-100, 'Institutional Digital Certificate')
    c.setFont('Helvetica', 14); c.drawCentredString(width/2, height-135, 'Digitally issued, printable, and publicly verifiable'); c.drawCentredString(width/2, height-190, 'Awarded to')
    fit_text(c, cert.candidate_name, width/2, height-235, width-160)
    t = c.beginText(80, height-310); t.setFont('Helvetica', 12.5); t.setLeading(22)
    lines = [f'For: {cert.description}', f'Issued on: {cert.issue_date}', f'Issuing authority: {cert.issuing_authority}', f'Issuer: {cert.issuer_name}' + (f' ({cert.issuer_details})' if cert.issuer_details else ''), f'Certificate ID: {cert.cert_id}', f'Verification URL: {build_verify_url(cert.cert_id)}']
    if cert.extra_details: lines.insert(4, f'Additional details: {cert.extra_details}')
    for line in lines: t.textLine(line)
    c.drawText(t); c.drawImage(ImageReader(qr_image(build_verify_url(cert.cert_id))), width-170, 85, width=95, height=95)
    c.setFont('Helvetica', 10); c.drawString(78, 115, 'Scan the QR code or visit the verification URL to confirm authenticity.'); c.drawString(78, 98, f'Status at issue time: {cert.status.upper()}'); c.drawString(78, 81, f'Signature: {cert.signature[:24]}...')
    c.line(80, 160, 260, 160); c.drawString(80, 143, cert.issuer_name); c.drawString(80, 127, cert.issuer_details or 'Authorized Issuer'); c.showPage(); c.save(); buffer.seek(0)
    reader = PdfReader(buffer); writer = PdfWriter()
    for page in reader.pages: writer.add_page(page)
    writer.add_metadata({'/Title': f'Certificate {cert.cert_id}','/CertID': cert.cert_id,'/CertSignature': cert.signature,'/VerifyURL': build_verify_url(cert.cert_id)})
    out = io.BytesIO(); writer.write(out); out.seek(0); return out

def bootstrap_admin():
    email = os.getenv('ADMIN_BOOTSTRAP_EMAIL', 'admin@example.edu').lower().strip(); password = os.getenv('ADMIN_BOOTSTRAP_PASSWORD', 'ChangeMeNow123!')
    if not User.query.filter_by(email=email).first():
        u = User(email=email, full_name='Bootstrap Administrator', role='super_admin'); u.set_password(password); db.session.add(u); db.session.commit()

@app.route('/')
def home():
    total = Certificate.query.count(); valid = Certificate.query.filter_by(status='valid').count(); revoked = Certificate.query.filter_by(status='revoked').count(); recent = Certificate.query.order_by(desc(Certificate.created_at)).limit(5).all()
    return render_template('public/home.html', total=total, valid=valid, revoked=revoked, recent=recent)

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(email=request.form['email'].strip().lower()).first()
        if user and user.check_password(request.form['password']):
            login_user(user); log_event('login', 'user', str(user.id)); return redirect(url_for('admin_dashboard'))
        flash('Invalid credentials.')
    return render_template('auth/login.html')

@app.route('/logout')
@login_required
def logout():
    log_event('logout', 'user', str(current_user.id)); logout_user(); return redirect(url_for('home'))

@app.route('/admin')
@role_required('super_admin','admin','verifier')
def admin_dashboard():
    total = Certificate.query.count(); valid = Certificate.query.filter_by(status='valid').count(); revoked = Certificate.query.filter_by(status='revoked').count(); users = User.query.count(); logs = AuditLog.query.order_by(desc(AuditLog.created_at)).limit(20).all()
    return render_template('admin/dashboard.html', total=total, valid=valid, revoked=revoked, users=users, logs=logs)

@app.route('/admin/users', methods=['GET','POST'])
@role_required('super_admin')
def admin_users():
    if request.method == 'POST':
        u = User(email=request.form['email'].strip().lower(), full_name=request.form['full_name'].strip(), role=request.form['role'].strip()); u.set_password(request.form['password']); db.session.add(u); db.session.commit(); log_event('create_user', 'user', str(u.id), u.email); flash('User created.'); return redirect(url_for('admin_users'))
    return render_template('admin/users.html', users=User.query.order_by(desc(User.created_at)).all())

@app.route('/admin/issue', methods=['GET','POST'])
@role_required('super_admin','admin')
def issue_certificate():
    if request.method == 'POST':
        c = Certificate(cert_id=generate_cert_id(), candidate_name=request.form['candidate_name'].strip(), issue_date=request.form['issue_date'].strip(), issuing_authority=request.form['issuing_authority'].strip(), issuer_name=request.form['issuer_name'].strip(), issuer_details=request.form.get('issuer_details','').strip(), description=request.form['description'].strip(), extra_details=request.form.get('extra_details','').strip())
        c.signature = sign_payload(canonical_payload(c)); db.session.add(c); db.session.commit(); log_event('issue_certificate', 'certificate', c.cert_id, c.candidate_name); flash(f'Certificate {c.cert_id} issued.'); return redirect(url_for('public_certificate', cert_id=c.cert_id))
    return render_template('admin/issue.html')

@app.route('/admin/certificates')
@role_required('super_admin','admin','verifier')
def admin_certificates():
    q = request.args.get('q','').strip(); records = Certificate.query
    if q:
        like = f'%{q}%'; records = records.filter(or_(Certificate.cert_id.ilike(like), Certificate.candidate_name.ilike(like), Certificate.issuing_authority.ilike(like)))
    return render_template('admin/certificates.html', records=records.order_by(desc(Certificate.created_at)).all(), query=q)

@app.route('/admin/certificate/<cert_id>/revoke', methods=['POST'])
@role_required('super_admin','admin')
def revoke_certificate(cert_id):
    c = Certificate.query.filter_by(cert_id=cert_id).first_or_404(); c.status = 'revoked'; db.session.commit(); log_event('revoke_certificate', 'certificate', cert_id); flash('Certificate revoked.'); return redirect(url_for('admin_certificates'))

@app.route('/admin/audit-logs')
@role_required('super_admin','admin')
def audit_logs():
    return render_template('admin/audit_logs.html', logs=AuditLog.query.order_by(desc(AuditLog.created_at)).limit(300).all())

@app.route('/certificate/<cert_id>')
def public_certificate(cert_id):
    c = Certificate.query.filter_by(cert_id=cert_id).first_or_404(); log_event('view_public_certificate', 'certificate', cert_id); return render_template('public/certificate.html', cert=c, verify_url=build_verify_url(cert_id))

@app.route('/certificate/<cert_id>/pdf')
def download_pdf(cert_id):
    c = Certificate.query.filter_by(cert_id=cert_id).first_or_404(); log_event('download_pdf', 'certificate', cert_id); return send_file(generate_pdf(c), as_attachment=True, download_name=f'{cert_id}.pdf', mimetype='application/pdf')

@app.route('/verify', methods=['GET','POST'])
def verify():
    result = None
    if request.method == 'POST':
        cert_id = request.form.get('cert_id','').strip(); file = request.files.get('certificate_pdf')
        if cert_id:
            c = Certificate.query.filter_by(cert_id=cert_id).first(); result = {'status': 'VERIFIED' if c and c.status=='valid' else 'REVOKED' if c else 'NOT FOUND', 'certificate': c, 'message': 'Certificate ID found in trusted registry.' if c and c.status=='valid' else 'Certificate exists but has been revoked.' if c else 'Certificate ID does not exist in the trusted registry.'}; log_event('verify_by_id','certificate',cert_id,result['status'])
        elif file and file.filename.lower().endswith('.pdf'):
            try:
                meta = PdfReader(file).metadata or {}; meta_id = meta.get('/CertID'); meta_sig = meta.get('/CertSignature'); c = Certificate.query.filter_by(cert_id=meta_id).first() if meta_id else None
                if not meta_id or not meta_sig: result = {'status':'INVALID','message':'Uploaded PDF does not contain verifiable certificate metadata.'}
                elif not c: result = {'status':'NOT FOUND','message':'Certificate metadata found, but no trusted record exists.'}
                else:
                    expected = sign_payload(canonical_payload(c))
                    if meta_sig != c.signature or expected != c.signature: result = {'status':'TAMPERED','message':'PDF metadata does not match the trusted record.'}
                    elif c.status != 'valid': result = {'status':'REVOKED','message':'Certificate matches the trusted record but has been revoked.','certificate':c}
                    else: result = {'status':'VERIFIED','message':'Uploaded PDF matches the trusted record.','certificate':c}
                log_event('verify_by_pdf','certificate',meta_id or '',result['status'])
            except Exception as exc:
                result = {'status':'ERROR','message':f'Could not read PDF: {exc}'}
        else: result = {'status':'INPUT NEEDED','message':'Enter a certificate ID or upload a PDF file.'}
    return render_template('public/verify.html', result=result)

@app.errorhandler(403)
def forbidden(e): return render_template('public/error.html', code=403, message='You do not have permission to access this page.'), 403
@app.errorhandler(404)
def not_found(e): return render_template('public/error.html', code=404, message='The requested page was not found.'), 404

with app.app_context():
    db.create_all(); bootstrap_admin()

if __name__ == '__main__': app.run(debug=True)
