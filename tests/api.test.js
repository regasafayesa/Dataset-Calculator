const request = require('supertest');
const app = require('../server');

describe('API auth and history', ()=>{
  let token;
  const user = 'testuser';
  const pass = 'secret123';

  test('register', async ()=>{
    const res = await request(app).post('/api/register').send({ user, pass });
    expect(res.statusCode).toBe(200);
    expect(res.body.token).toBeTruthy();
    token = res.body.token;
  });

  test('login', async ()=>{
    const res = await request(app).post('/api/login').send({ user, pass });
    expect(res.statusCode).toBe(200);
    expect(res.body.token).toBeTruthy();
  });

  test('post and get history', async ()=>{
    const r1 = await request(app).post('/api/history').set('Authorization', 'Bearer ' + token).send({ e: '1+1', r: '2' });
    expect(r1.statusCode).toBe(200);
    const r2 = await request(app).get('/api/history').set('Authorization', 'Bearer ' + token);
    expect(r2.statusCode).toBe(200);
    expect(Array.isArray(r2.body)).toBe(true);
    expect(r2.body.length).toBeGreaterThanOrEqual(1);
  });
});
