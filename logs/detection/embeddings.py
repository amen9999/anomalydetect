"""Turn log messages into vectors with a pre-trained BERT model."""

from functools import lru_cache
from threading import Lock

from django.conf import settings

MAX_TOKENS = 512  # the longest input BERT accepts

# Without it, two requests that arrive before BERT is ready would both load it
_loading = Lock()


@lru_cache(maxsize=1)
def _load_model():
    # Imported here so that commands that don't need BERT start quickly
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(settings.BERT_MODEL)
    model = AutoModel.from_pretrained(settings.BERT_MODEL)
    model.eval()
    return tokenizer, model


def embed(message):
    """Return the vector of BERT's [CLS] token, which stands for the whole message."""
    import torch

    with _loading:
        tokenizer, model = _load_model()
    inputs = tokenizer(message, return_tensors='pt', truncation=True, max_length=MAX_TOKENS)
    with torch.no_grad():
        output = model(**inputs)
    return output.last_hidden_state[0, 0].tolist()
