import subprocess

API_KEY = "sk-live-secret-password-12345"

def run_user_command(user_input):
    subprocess.call("echo " + user_input, shell=True)

def calculate_math(expr):
    return eval(expr)