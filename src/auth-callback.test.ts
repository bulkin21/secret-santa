import{describe,it,expect}from'vitest';import{authParameters}from'./auth-callback';
describe('mail links before HashRouter',()=>{
it('captures implicit recovery tokens before the hash is used as a route',()=>{expect(authParameters('https://x.github.io/secret-santa/#access_token=access&refresh_token=refresh&type=recovery')).toMatchObject({base:'https://x.github.io/secret-santa/',hasAuth:true,type:'recovery',accessToken:'access',refreshToken:'refresh'});});
it('captures cross-device token hashes and PKCE codes',()=>{expect(authParameters('https://x.github.io/secret-santa/?token_hash=hash&type=recovery')).toMatchObject({hasAuth:true,tokenHash:'hash',type:'recovery'});expect(authParameters('https://x.github.io/secret-santa/?flow=recovery&code=pkce#/login')).toMatchObject({hasAuth:true,flow:'recovery',code:'pkce'});});
it('preserves ordinary routes and detects failed email links',()=>{expect(authParameters('https://x.github.io/secret-santa/#/admin').hasAuth).toBe(false);expect(authParameters('https://x.github.io/secret-santa/#error=access_denied').error).toBe('access_denied');});
});
