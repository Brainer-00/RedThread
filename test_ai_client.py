from unittest.mock import patch, Mock
from ai_client import chat, parse_json, BASE_URL, routed_chat, AI_TIMEOUT
import requests
from investigation import transcribe

def test():
    mock=Mock()
    mock.json.return_value={'choices':[{'message':{'content':'OK'}}]}
    with patch('ai_client.requests.post',return_value=mock) as post:
        assert chat('test-key','free/gemini-4-hydrogen','system','hello')=='OK'
        args,kwargs=post.call_args
        assert args[0]==BASE_URL+'/chat/completions'
        assert kwargs['timeout']==AI_TIMEOUT==(10,120)
        assert kwargs['headers']['Authorization']=='Bearer test-key'
        assert kwargs['json']['messages'][1]['content']=='hello'
        assert transcribe([('image/png',b'abc')],'test-key','free/gemini-4-hydrogen')=='OK'
        payload=post.call_args.kwargs['json']
        assert payload['messages'][1]['content'][1]['image_url']['url']=='data:image/png;base64,YWJj'
    assert parse_json('[{"id":"C01"}]')[0]['id']=='C01'
    with patch('ai_client.chat',side_effect=[requests.Timeout(), '[{"id":"C01"}]']) as call:
        value,model=routed_chat('primary','free/gemini-4-hydrogen','system','case',fallback=('secondary','free/glm-5.3-flash'),json_output=True)
        assert value[0]['id']=='C01' and model=='free/glm-5.3-flash'
        assert call.call_count==2
    print('PASS: APINex transport, multimodal payload and JSON decoding.')

if __name__=='__main__': test()
