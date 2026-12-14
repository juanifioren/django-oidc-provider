from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlsplit
from urllib.parse import urlunsplit

# Prompt values that send the user to the login page. They are removed from the
# page the user returns to, or the request would ask for a login again (#187, #388).
LOGIN_PROMPTS = ("login", "select_account")


def strip_prompt_login(path):
    """
    Strips 'login' and 'select_account' from the 'prompt' query parameter.
    """
    uri = urlsplit(path)
    query_params = parse_qs(uri.query)
    prompt_list = query_params.get("prompt", "")[0].split()
    if any(value in prompt_list for value in LOGIN_PROMPTS):
        prompt_list = [value for value in prompt_list if value not in LOGIN_PROMPTS]
        query_params["prompt"] = " ".join(prompt_list)
    if not query_params["prompt"]:
        del query_params["prompt"]
    uri = uri._replace(query=urlencode(query_params, doseq=True))
    return urlunsplit(uri)
