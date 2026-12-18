import json, os, re, time, uuid, pathlib
from scanner import scan
PAGE = pathlib.Path(__file__).with_name('index.html').read_text()
def table():
    import boto3
    return boto3.resource('dynamodb').Table(os.environ['TABLE'])
def reply(status, body, kind='application/json'):
    return {'statusCode':status,'body':body if kind=='text/html' else json.dumps(body,default=int),'headers':{
        'content-type':kind,'x-content-type-options':'nosniff','x-frame-options':'DENY',
        'content-security-policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"}}
def handler(event, _):
    method, path = event['requestContext']['http']['method'], event['rawPath']
    if path=='/': return reply(200,PAGE,'text/html')
    user = event.get('headers',{}).get('x-client-id','')
    if not re.fullmatch(r'[0-9a-f-]{36}',user): return reply(400,{'error':'Bad client id'})
    if method=='GET':
        from boto3.dynamodb.conditions import Key
        items = table().query(KeyConditionExpression=Key('user').eq(user),ScanIndexForward=False,Limit=10)['Items']
        return reply(200,items)
    try:
        code = json.loads(event['body'])['code']
        if len(code.encode('utf-8'))>100_000: return reply(413,{'error':'File too large (100 KB max)'})
        findings = scan(code)[:100]
    except (SyntaxError, ValueError, KeyError, TypeError, RecursionError):
        return reply(400,{'error':'Could not parse that as Python code'})
    score = max(0,100-sum(20 if f['severity']=='High' else 10 for f in findings))
    now = int(time.time())
    table().put_item(Item={'user':user,'at':f'{now}-{uuid.uuid4().hex[:6]}','score':score,'count':len(findings),'ttl':now+30*86400})
    return reply(200,{'score':score,'findings':findings})
