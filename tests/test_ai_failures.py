from unittest.mock import Mock

import pytest

from honeymind.ai.llm_client import LLMClient


@pytest.mark.parametrize(
    "response",
    [
        TimeoutError("synthetic secret"),
        {"message": {"content": "x" * 16385}},
        {"message": {"content": 7}},
    ],
)
def test_model_failures(response, caplog):
    client = LLMClient()
    client._available = True
    client._client = Mock()
    if isinstance(response, Exception):
        client._client.chat.side_effect = response
    else:
        client._client.chat.return_value = response
    assert client.generate("synthetic", "synthetic") is None
    assert "synthetic secret" not in caplog.text


def test_unavailable_never_calls_model():
    client = LLMClient()
    client._available = False
    client._client = Mock()
    assert client.generate("a", "b") is None
    assert list(client.stream("a", "b")) == []
    client._client.chat.assert_not_called()


def test_interrupted_stream(caplog):
    def broken(**kwargs):
        yield {"message": {"content": "safe"}}
        raise TimeoutError("synthetic secret")

    client = LLMClient()
    client._available = True
    client._client = Mock()
    client._client.chat.side_effect = broken
    assert list(client.stream("a", "b")) == ["safe"]
    assert client.stats.failures == 1
    assert "synthetic secret" not in caplog.text
