from unittest.mock import patch, Mock
from ai_client import chat, parse_json, BASE_URL
from investigation import transcribe

def test():
    mock=Mock()
    mock.json.return_value={'choices':[{'message':{'content':'OK'}}]}
    with patch('ai_client.requests.post',return_value=mock) as post:
        assert chat('test-key','free/gemini-4-hydrogen','system','hello')=='OK'
        args,kwargs=post.call_args
        assert args[0]==BASE_URL+'/chat/completions'
        assert kwargs['headers']['Authorization']=='Bearer test-key'
        assert kwargs['json']['messages'][1]['content']=='hello'
        assert transcribe([('image/png',b'abc')],'test-key','free/gemini-4-hydrogen')=='OK'
        payload=post.call_args.kwargs['json']
        assert payload['messages'][1]['content'][1]['image_url']['url']=='data:image/png;base64,YWJj'
    assert parse_json('[{"id":"C01"}]')[0]['id']=='C01'
    print('PASS: APINex transport, multimodal payload and JSON decoding.')

if __name__=='__main__': test()
