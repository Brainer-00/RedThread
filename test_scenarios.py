"""Diverse scenario regressions. Public reports are synthetic fixtures, never live evidence."""
import io
from unittest.mock import patch
from PIL import Image, ImageDraw, ImageFont
from knowledge import Report,build,infer
from case_context import topics, public_anchors
from sources import extract_local
from investigation import research_queries,relevance,assessment,full_investigation,VERIFICATION,BACKGROUND,reasoning_match
from vision import local_ocr,prepare_images

CASES=[
 ('Pakistan benefit','A WhatsApp says my Benazir Income Support Programme payment is ready but I must pay a processing fee.','benefit_notice','BISP'),
 ('Pakistan SIM','My SIM is blocked and a caller asks for SIM verification.','sim_security','SIM'),
 ('Pakistan identity','A message claims NADRA needs CNIC renewal.','identity_notice','NADRA'),
 ('Global task','Someone offered to pay me to rate restaurants. I must top up my own balance before I can withdraw.','task_work','rating'),
 ('Unexpected package','We got a parcel we never ordered. Scan the QR code on the card.','unordered_package','brushing'),
 ('Tech support','An unexpected technical support call wants remote access.','tech_support','remote access'),
 ('Rental','The landlord wants a rental deposit before viewing.','rental','rental'),
 ('Invoice','Our supplier emailed new bank details on the invoice.','invoice','invoice'),
 ('Romance','Someone on an online dating app wants money.','romance','dating'),
 ('Ticket','Concert tickets for resale on social media.','ticket_resale','ticket'),
 ('Recovery','A service says it can recover my stolen crypto for a fee.','account_recovery','recovery'),
 ('Tax','A tax refund message asks for payment.','tax_notice','tax'),
 ('Bank','A bank account verification notice arrived.','banking','bank'),
 ('Delivery','My parcel delivery failed and a fee is requested.','parcel_delivery','parcel'),
 ('Giveaway','MrBeast giveaway on Discord says claim free credits.','giveaway','MrBeast'),
 ('Challan','I received a challan in Karachi through SMS.','traffic_fine','challan'),
]

def run():
    for name,story,topic,term in CASES:
        case=extract_local(Report('C01',name,story))
        assert topic in topics(story),(name,topics(story))
        queries=research_queries(case,'',True)
        assert any(term.lower() in q.lower() for q,_ in queries),(name,queries)
    case=extract_local(Report('C01','BISP',CASES[0][1]))
    official=extract_local(Report('R01','BISP official warning','Benazir Income Support Programme warns against processing fee messages.','https://bisp.gov.pk/advisory'))
    other=extract_local(Report('R02','Fake delivery','Parcel delivery registration fee message.','https://news.example.com/article'))
    assert relevance(case,official)==VERIFICATION
    assert relevance(case,other)==BACKGROUND
    task=extract_local(Report('C01','Task',CASES[3][1]))
    assert assessment(infer(build([task],case_id='C01'))[0],'C01')['status']=='Precaution advised',task.tactics
    pkg=extract_local(Report('C01','Package',CASES[4][1]))
    assert relevance(pkg,other)==BACKGROUND
    advisory=Report('R03','Brushing scam','Unexpected package with a QR code.','https://consumer.ftc.gov/advisory')
    assert relevance(pkg,advisory)==VERIFICATION
    unknown=extract_local(Report('C01','Novel','They offered escrow and then demanded shipping insurance.'))
    assert len(public_anchors(unknown.text))>=2 and not topics(unknown.text)
    assert any('escrow' in q and 'shipping insurance' in q for q,_ in research_queries(unknown,'',True))
    match=Report('R04','Escrow shipping insurance warning','Fraudulent escrow requests for shipping insurance.','https://news.example.com/report')
    assert relevance(unknown,match)==VERIFICATION
    assert relevance(unknown,other)==BACKGROUND
    private=Report('C01','Private','My name is Alice Example. Escrow and shipping insurance. alice@example.com 1234567890')
    assert all('Alice' not in q and 'example.com' not in q and '1234567890' not in q for q,_ in research_queries(private,'',True))
    benign=extract_local(Report('C01','Benign','Bank security alert: never share your OTP or password. Contact support immediately if you did not request this login.'))
    assert 'credential_request' not in benign.tactics
    assert assessment(infer(build([benign],case_id='C01'))[0],'C01')['status']=='Unresolved'
    assert 'traffic_fine' not in topics('University admission challan payment due in Karachi')
    generic=Report('C01','Government grant','I received a government grant payment notice in London.')
    assert 'government_benefit' in topics(generic.text) and 'benefit_notice' not in topics(generic.text)
    assert all('BISP' not in q and 'Pakistan' not in q for q,_ in research_queries(generic,'',True))
    assert relevance(generic,official)==BACKGROUND
    identity=Report('C01','Identity','An identity card renewal notification arrived in London.')
    assert 'identity_document' in topics(identity.text)
    assert all('NADRA' not in q for q,_ in research_queries(identity,'',True))
    from sources import source_link
    assert source_link('https://8171.bisp.gov.pk/')
    assert not source_link('https://8171.bisp.gov.pk/?next=example')
    assert not source_link('https://8171.bisp.gov.pk/',{'bisp.gov.pk'})
    # Real generated pixels, actual installed Tesseract, then screenshot-only investigation.
    image=Image.new('RGB',(1000,430),'white')
    draw=ImageDraw.Draw(image); font=ImageFont.truetype('DejaVuSans.ttf',37)
    draw.multiline_text((30,30),'Unexpected package\nWe received a parcel we never ordered.\nScan the QR code on the enclosed card.\nIs this safe?',font=font,fill='black',spacing=16)
    buf=io.BytesIO(); image.save(buf,format='PNG')
    images=[('image/png',buf.getvalue())]
    text=local_ocr(prepare_images(images))
    assert 'parcel' in text.lower() and 'qr code' in text.lower(),text
    with patch('investigation.search',return_value=[advisory]),patch('investigation.read_public_source',side_effect=lambda r,*a:r):
        rows,rep,qs,warnings,note=full_investigation('','','mock','','model','','','model',images,lambda *a,**kw:None)
    assert 'unordered_package' in topics(rows[0].text) and qs
    assert any(relevance(rows[0],r)==VERIFICATION for r in rows[1:])
    assert not any(reasoning_match(rows[0],r) for r in rows[1:])
    # Named financial providers and a question about compromise are not interchangeable.
    jazz=extract_local(Report('C01','Case','Someone claiming to be a JazzCash representative called me and said my account would be blocked immediately unless I shared my OTP. Is this genuine?'))
    assert any('JazzCash' in q and 'site:jazzcash.com.pk' in q for q,_ in research_queries(jazz,'',True))
    assert assessment(infer(build([jazz],case_id='C01'))[0],'C01')['status']=='Precaution advised',jazz.tactics
    jc=extract_local(Report('R01','JazzCash support','JazzCash will never ask for your PIN, OTP or password.','https://www.jazzcash.com.pk/contact-us/'))
    assert relevance(jazz,jc)==VERIFICATION and source_link(jc.source)
    ep=extract_local(Report('R02','Easypaisa alert','Easypaisa callers ask for your OTP immediately.','https://news.example.com/ep'))
    assert relevance(jazz,ep)==BACKGROUND
    assert 'account_compromise' not in extract_local(Report('C01','Case','Could compromised Discord accounts be involved in a MrBeast giveaway?')).tactics
    assert 'account_compromise' in extract_local(Report('C01','Case','A compromised Discord account sent a MrBeast giveaway.')).tactics
    # Generalized brand support must also work for another wallet.
    easy=extract_local(Report('C01','Case','Easypaisa representative asked me to share my MPIN immediately.'))
    assert any('site:easypaisa.com.pk' in q for q,_ in research_queries(easy,'',True))
    assert 'credential_request' in easy.tactics
    print('PASS: 16 diverse cases, novel concepts, privacy, benign notice, real OCR and screenshot-only research.')

if __name__=='__main__': run()
