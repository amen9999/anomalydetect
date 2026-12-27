from django import forms

LEVELS = ['INFO', 'WARNING', 'ERROR', 'DEBUG']


class LogForm(forms.Form):
    message = forms.CharField(max_length=10_000)
    source = forms.CharField(max_length=100)
    level = forms.ChoiceField(choices=[(level, level) for level in LEVELS])
