def compile_value(text):
    return compile(text, "<expression>", "eval")


def calculate(user_text):
    value = compile_value(user_text)
    return eval(value)
