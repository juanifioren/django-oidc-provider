.. _templates:

Templates
#########

Add your own templates files inside a folder named ``templates/oidc_provider/``.
You can copy the sample html files here and customize them with your own style.

authorize.html
==============
::

    <h1>Request for Permission</h1>

    <p>Client <strong>{{ client.name }}</strong> would like to access this information of you ...</p>

    <form method="post" action="{% url 'oidc_provider:authorize' %}">

        {% csrf_token %}

        {{ hidden_inputs }}

        <ul>
        {% for scope in scopes %}
            <li><strong>{{ scope.name }}</strong><br><i>{{ scope.description }}</i></li>
        {% endfor %}
        </ul>

        <input type="submit" value="Decline" />
        <input name="allow" type="submit" value="Authorize" />

    </form>

Keep ``{% csrf_token %}`` and ``{{ hidden_inputs }}`` inside the form. The authorize endpoint accepts authorization requests by POST too (OIDC Core 3.1.2.1), and it uses the fields of this form to tell a consent submission apart from a new authorization request. When ``CsrfViewMiddleware`` is enabled, consent submissions are checked for a valid CSRF token.

error.html
==========
::

    <h3>{{ error }}</h3>
    <p>{{ description }}</p>

You can also customize paths to your custom templates by putting them in ``OIDC_TEMPLATES`` in the settings.

The following contexts will be passed to the ``authorize`` and ``error`` templates respectively::

    # For authorize template
    {
        'client': 'an instance of Client for the auth request',
        'hidden_inputs': 'a rendered html with all the hidden inputs needed for AuthorizeEndpoint',
        'params': 'a dict containing the params in the auth request',
        'scopes': 'a list of scopes'
    }

    # For error template
    {
        'error': 'string stating the error',
        'description': 'string stating description of the error'
    }

end_session_prompt.html
=======================

Read more at :doc:`Session Management > Logout consent prompt </sections/sessionmanagement>` section.

end_session_completed.html
==========================

Read more at :doc:`Session Management > Other scenarios <../sections/sessionmanagement>` section.

end_session_failed.html
=======================

Read more at :doc:`Session Management > Other scenarios <../sections/sessionmanagement>` section.
