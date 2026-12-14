from unittest.mock import patch, Mock
from ai_client import chat, parse_json, BASE_URL, routed_chat, AI_TIMEOUT, validate_answer
from investigation import transcribe
from vision import validate_vision, usable, read_screenshots
from PIL import Image
import io
import requests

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
    assert parse_json('[{"id":"C01"}]')[0]['id']=='C01'
    with patch('ai_client.chat',side_effect=[requests.Timeout(), '[{"id":"C01"}]']) as call:
        value,model=routed_chat('primary','free/gemini-4-hydrogen','system','case',fallback=('secondary','free/glm-5.3-flash'),json_output=True)
        assert value[0]['id']=='C01' and model=='free/glm-5.3-flash'
        assert call.call_count==2
    img=io.BytesIO(); Image.new('RGB',(100,100),'white').save(img,format='PNG')
    data=[('image/png',img.getvalue())]
    refusal='I cannot transcribe screenshots because I do not have image reading tools available.'
    assert not usable(refusal)
    with patch('vision.local_ocr',return_value=''), patch('ai_client.chat',side_effect=[refusal,'[{"status":"readable","text":"MrBeast giveaway casino bonus"}]']) as call:
        text=transcribe(data,'primary','model',fallback=('secondary','model2'))
        assert 'MrBeast' in text and call.call_count==2 and refusal not in text
    with patch('vision.local_ocr',return_value='MrBeast giveaway casino bonus'),patch('ai_client.chat',return_value=refusal):
        assert 'Local text recognition' in transcribe(data,'primary','model')
    with patch('vision.local_ocr',return_value=''),patch('ai_client.chat',return_value=refusal):
        try: transcribe(data,'primary','model')
        except ValueError: pass
        else: raise AssertionError('Refusal must not be accepted as evidence')
    try: validate_vision([{'status':'readable','text':refusal}])
    except ValueError: pass
    else: raise AssertionError('JSON-wrapped refusal must be rejected')
    try: validate_answer([{'summary':'You are talking to GLM, from Zhipu AI. Here are some findings.'}],set())
    except ValueError: pass
    else: raise AssertionError('Identity boilerplate must be rejected')
    result=validate_answer([{'summary':'**The message contains a suspicious giveaway claim.**','sources':['R01','R99'],'steps':['Do not pay.']}],{'R01'})
    assert '**' not in result['summary'] and result['sources']==['R01']
    long_step='Verify the offer independently. '*12
    result=validate_answer([{'summary':'The message contains a suspicious giveaway claim.','steps':[long_step]}],set())
    assert len(result['steps'][0])<=280 and result['steps'][0].endswith('…')
    assert (result['steps'][0][:-1]+' ') in long_step
    print('PASS: transport, fallback, refusal handling, image evidence and structured answer.')

if __name__=='__main__': test()
