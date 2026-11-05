def test_package_importable():
    import cybernews_agent

    assert cybernews_agent.__version__ == '0.1.0'


def test_pydantic_ai_importable():
    import pydantic_ai

    assert pydantic_ai.__version__
