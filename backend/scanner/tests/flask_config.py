from flask import Flask

app = Flask(__name__)
app.config['SECRET_KEY'] = 'aaaaaaa'
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://admin:Pa55word99@db.internal/prod"
app.config["DEBUG"] = False
