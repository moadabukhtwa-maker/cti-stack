"""Durable RabbitMQ queue with a dead-letter queue for bundles OpenCTI rejects."""
import json, os
import aio_pika

QUEUE, DEAD = "cti.bundles", "cti.bundles.dead"


class Queue:
    async def connect(self):
        self.conn = await aio_pika.connect_robust(os.environ["AMQP_URL"])
        self.ch = await self.conn.channel(publisher_confirms=True)
        await self.ch.set_qos(prefetch_count=1)
        await self.ch.declare_queue(DEAD, durable=True)
        self.queue = await self.ch.declare_queue(QUEUE, durable=True, arguments={
            "x-dead-letter-exchange": "", "x-dead-letter-routing-key": DEAD})
        return self

    async def publish(self, bundle, key=QUEUE):
        await self.ch.default_exchange.publish(
            aio_pika.Message(json.dumps(bundle).encode(), content_type="application/json",
                             delivery_mode=aio_pika.DeliveryMode.PERSISTENT), routing_key=key)
